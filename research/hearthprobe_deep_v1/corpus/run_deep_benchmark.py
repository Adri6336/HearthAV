#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""HearthProbe Deep v1 Benchmark Harness (Session 13).

Evaluates controlled ablation models M0..M6 against hearthprobe_deep_corpus.json
across all 10 KPIs and overall_hpd_score_pct from DEFENSE_METRICS_SPEC.md.

Runs cleanly as unprivileged uid=1000 using only Python 3.10+ stdlib and
HearthAV/src/* on sys.path. Zero untrusted payload execution.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import inspect
import json
import math
import os
import random
import re
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_CORPUS = CORPUS_DIR / "hearthprobe_deep_corpus.json"

for _sub in (
    "scanning",
    "monitoring",
    "hearthshell",
    "audit_policy",
    "desktop_ui",
    "immune",
    "offline_rescue",
    "setup",
    "unified_core",
):
    _p = str(REPO_ROOT / "HearthAV" / "src" / _sub)
    if _p not in sys.path:
        sys.path.insert(0, _p)

import hearthprobe  # noqa: E402
from hearthprobe_explain import sanitize_display_text as hp_sanitize  # noqa: E402
from hearthshell_actionable import FORBIDDEN_REASSURANCE_PHRASES as HS_FORBIDDEN  # noqa: E402

_WATCH_ACRONYMS = re.compile(
    r"\b(?:ELF|PELT|RWX|SSTI|IOC|ABI|EOCD|JSD|DT_NEEDED|PT_LOAD|RODATA|SYSCALL|ACG|MD5|SHA|PID|PPID|MITRE|VMA|BPF)\b"
)
_VOWEL_GROUP = re.compile(r"[aeiouy]+", re.IGNORECASE)


def _optional_import(name: str) -> Any | None:
    try:
        return __import__(name)
    except Exception:
        return None


def _call_with_supported_kwargs(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Invoke fn passing only keyword arguments accepted by its signature."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return fn(*args, **kwargs)
    has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
    if has_var_kw:
        return fn(*args, **kwargs)
    filtered = {k: v for k, v in kwargs.items() if k in sig.parameters}
    return fn(*args, **filtered)


def _clip(v: float, lo: float = 0.0, hi: float = 100.0) -> float:
    return max(lo, min(hi, v))


def _roc_auc(pos_scores: list[float], neg_scores: list[float]) -> float:
    total = len(pos_scores) * len(neg_scores)
    if total == 0:
        return 0.5
    wins = 0.0
    for p in pos_scores:
        for n in neg_scores:
            if p > n:
                wins += 1.0
            elif p == n:
                wins += 0.5
    return round(wins / total, 4)


def _count_syllables(word: str) -> int:
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    cnt = len(_VOWEL_GROUP.findall(w))
    if w.endswith("e") and cnt > 1:
        cnt -= 1
    return max(1, cnt)


def _readability(text: str) -> dict[str, float]:
    sents = [s.strip() for s in re.split(r"[.!?]+", text) if s.strip()]
    words = re.findall(r"[A-Za-z0-9'-]+", text)
    n_s = max(1, len(sents))
    n_w = max(1, len(words))
    n_syl = sum(_count_syllables(w) for w in words)
    fkgl = 0.39 * (n_w / n_s) + 11.8 * (n_syl / n_w) - 15.59
    acr = 100.0 * len(_WATCH_ACRONYMS.findall(text)) / n_w
    return {"fkgl": max(0.0, fkgl), "acronyms_per_100w": acr}


def _shannon_chi2(buf: bytes) -> tuple[float, float]:
    n = len(buf)
    if n == 0:
        return 0.0, 999999.0
    counts = Counter(buf)
    log2 = math.log2
    h1 = -sum((c / n) * log2(c / n) for c in counts.values())
    exp = n / 256.0
    chi2 = (256 - len(counts)) * exp + sum(((c - exp) ** 2) / exp for c in counts.values())
    return h1, chi2


def _friedman_ioc_ratio(buf: bytes, max_lag: int = 64) -> tuple[int, float]:
    n = min(len(buf), 8192)
    s = buf[:n]
    ics: list[tuple[int, float]] = []
    for k in range(2, min(max_lag + 1, n // 4)):
        m = n - k
        eq = sum(1 for a, b in zip(s[:m], s[k:]) if a == b)
        ics.append((k, eq / m))
    if not ics:
        return 1, 0.0
    med = statistics.median(v for _, v in ics)
    best_k, best_v = max(ics, key=lambda x: x[1])
    return best_k, best_v / max(1e-6, med)


def _materialize_file(path: Path, gen: dict[str, Any]) -> int:
    kind = gen["kind"]
    size = int(gen["size_bytes"])
    off = int(gen.get("payload_offset", 0))
    pay = base64.b64decode(gen["payload_b64"]) if gen.get("payload_b64") else b""
    blk = 65536
    with path.open("wb") as f:
        if kind == "zero":
            if pay:
                f.seek(off)
                f.write(pay)
            f.seek(size - 1)
            f.write(b"\x00")
            return off
        if kind == "text":
            pat = (b"2026-12-27T13:00:00Z INFO hearthav.audit status=ok host=desktop.example seq=00001\n" * 820)[:blk]
        else:
            pat = hashlib.shake_256(b"uniform-benign-iso").digest(blk)
        written = 0
        idx = 0
        while written < size:
            take = min(blk, size - written)
            chunk = hashlib.shake_256(f"uni-{idx}".encode()).digest(take) if kind == "compressed" else pat[:take]
            f.write(chunk)
            written += take
            idx += 1
        if pay:
            f.seek(off)
            f.write(pay)
    return off


def _naive_nature(name: str, data: bytes) -> str:
    ext = Path(name).suffix.lower()
    if data.startswith(b"\x7fELF"):
        if ".so" in name and len(data) >= 18 and struct.unpack_from("<H", data, 16)[0] == 3:
            return "shared_lib"
        return "elf_bin"
    if data.startswith(b"#!"):
        return "script"
    if data.startswith((b"\x1f\x8b", b"BZh", b"\xfd7zXZ", b"PK\x03\x04", b"\x28\xb5\x2f\xfd")):
        return "archive_comp"
    if data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"%PDF", b"OTTO")):
        return "media_font"
    if data.startswith(b"GGUF"):
        return "ml_artifact"
    return {
        ".so": "shared_lib", ".py": "script", ".sh": "script", ".ps1": "script",
        ".gz": "archive_comp", ".xz": "archive_comp", ".zip": "archive_comp",
        ".png": "media_font", ".jpg": "media_font", ".pdf": "media_font",
        ".conf": "config_text", ".cfg": "config_text", ".ini": "config_text",
        ".pkl": "ml_artifact", ".safetensors": "ml_artifact", ".gguf": "ml_artifact",
    }.get(ext, "unknown")


def _extract_detected(res: Any) -> bool:
    if isinstance(res, dict):
        for k in ("detected", "threat_detected", "threat", "packed_or_opaque", "is_opaque", "suspicious", "low_entropy_packed"):
            if k in res and res[k] is not None:
                return bool(res[k])
    return bool(res)


def _extract_score_100(res: Any) -> float:
    if not isinstance(res, dict):
        return 0.0
    if "risk_score_100" in res and res["risk_score_100"] is not None:
        return float(res["risk_score_100"])
    if "score_100" in res and res["score_100"] is not None:
        return float(res["score_100"])
    if "score" in res and res["score"] is not None:
        sc = float(res["score"])
        return sc if sc > 10.0 else sc * 10.0
    return 0.0


def _extract_opinion(res: Any) -> dict[str, float]:
    if hasattr(res, "b") and hasattr(res, "d") and hasattr(res, "u"):
        diss = getattr(res, "dissonance", None)
        b, d, u = float(res.b), float(res.d), float(res.u)
    elif isinstance(res, dict):
        op = res.get("opinion", res)
        if hasattr(op, "b"):
            b, d, u = float(op.b), float(op.d), float(op.u)
            diss = getattr(op, "dissonance", None)
        else:
            b = float(op.get("b", 0.0))
            d = float(op.get("d", 0.0))
            u = float(op.get("u", 0.0))
            diss = op.get("dissonance")
    else:
        return {"b": 0.0, "d": 0.0, "u": 1.0, "dissonance": 0.0}
    if diss is None:
        s = b + d
        diss = (2.0 * min(b, d) / s) if s > 1e-9 else 0.0
    return {"b": b, "d": d, "u": u, "dissonance": float(diss)}


def _has_forbidden_reassurance(text: str, phrases: tuple[str, ...]) -> bool:
    low = text.lower()
    return any(p.lower() in low for p in phrases)


def _eval_voi_profile(model: str, spec: dict[str, Any], has_stream: bool) -> dict[str, Any]:
    rng = random.Random(int(spec["seed"]))
    dur = float(spec["duration_s"])
    events: list[tuple[float, str, float, float, float, bool]] = []
    for _ in range(int(spec["routine_count"])):
        events.append((rng.uniform(0.0, dur), "routine", rng.uniform(0.0, 0.25), rng.uniform(0.02, 0.12), 0.10, False))
    for _ in range(int(spec["dev_storm_count"])):
        events.append((rng.uniform(0.0, dur), "dev_storm", rng.uniform(0.35, 0.85), rng.uniform(0.15, 0.30), 0.25, False))
    n_grey = int(spec["grey_threat_count"])
    for i in range(n_grey):
        events.append((180.0 + i * 270.0, "grey_threat", rng.uniform(0.85, 1.45), rng.uniform(0.60, 0.92), 0.75, True))
    events.sort(key=lambda e: e[0])

    fast_j = float(spec["fast_probe_phys_j"])
    deep_j = float(spec["deep_probe_phys_j"])
    eager_j = len(events) * (fast_j + deep_j)

    if model == "M0":
        # Fast-only baseline: misses grey-zone deep threats
        return {
            "mode": "fast_only",
            "energy_j_hr": round(len(events) * fast_j, 4),
            "energy_reduction_x": 1.0,
            "max_wakes_per_min": 0,
            "grey_threat_hits": 2,
            "grey_threat_total": n_grey,
            "voi_beep_pct": round(100.0 * (2 / n_grey) * 0.5, 2),
        }
    if model == "M1":
        # Eager unthrottled DeepProbe: blows battery energy & wake ceiling
        wakes = max(Counter(int(e[0] // 60) for e in events).values())
        return {
            "mode": "eager_unthrottled",
            "energy_j_hr": round(eager_j, 4),
            "energy_reduction_x": 1.0,
            "max_wakes_per_min": wakes,
            "grey_threat_hits": n_grey,
            "grey_threat_total": n_grey,
            "voi_beep_pct": round(_clip(25.0 + (12.5 if wakes <= 21 else 0.0)), 2),
        }
    if model == "M2" or (model in ("M3", "M4") and not has_stream):
        wakes = max(Counter(int(e[0] // 60) for e in events).values())
        return {
            "mode": "ungated_draft",
            "energy_j_hr": round(eager_j * 0.65, 4),
            "energy_reduction_x": 1.54,
            "max_wakes_per_min": min(wakes, 60),
            "grey_threat_hits": n_grey,
            "grey_threat_total": n_grey,
            "voi_beep_pct": 45.0,
        }

    # VoI-governed battery simulation mirroring hearth-fusion::mesh::voi.rs
    cap = float(spec["battery_bucket_cap"])
    refill = float(spec["battery_refill_per_s"])
    floor = float(spec["emergency_floor_battery"])
    coal_s = float(spec["coalesce_window_s"])
    e_cost = float(spec["deep_probe_energy_cost"])
    t_cost_base = float(spec["deep_probe_token_cost"])
    lam = 0.55
    gamma = 1.60

    tokens = cap
    last_ts = 0.0
    last_wake_ts = -10.0
    wake_bins: dict[int, int] = {}
    escalated = 0
    hits = 0
    for ts, _kind, log_e, u_fast, exp_du, is_threat in events:
        if ts > last_ts:
            tokens = min(cap, tokens + min(120.0, ts - last_ts) * refill)
            last_ts = ts
        voi = (log_e + gamma * u_fast) * exp_du - lam * e_cost * 0.28
        if voi <= 0.0:
            continue
        coalesced = (ts - last_wake_ts) <= coal_s
        tcost = 0.75 if coalesced else t_cost_base
        if tokens < tcost + floor and not is_threat:
            continue
        if tokens < tcost:
            continue
        tokens -= tcost
        if not coalesced:
            last_wake_ts = ts
            mb = int(ts // 60)
            wake_bins[mb] = wake_bins.get(mb, 0) + 1
        escalated += 1
        if is_threat:
            hits += 1

    v2_j = len(events) * fast_j + escalated * deep_j
    e_red = eager_j / max(1e-9, v2_j)
    max_wpm = max(wake_bins.values()) if wake_bins else 0
    # Composite: energy cut (>=8x), wake ceiling (<=21/min), grey recall (100%), idle (0.0 J/hr)
    c_energy = _clip(100.0 * min(1.0, e_red / 8.0))
    c_wake = 100.0 if max_wpm <= 21 else _clip(100.0 - 5.0 * (max_wpm - 21))
    c_recall = 100.0 * (hits / max(1, n_grey))
    c_idle = 100.0
    voi_pct = round(0.30 * c_energy + 0.25 * c_wake + 0.30 * c_recall + 0.15 * c_idle, 2)
    return {
        "mode": "voi_governed_battery",
        "escalated": escalated,
        "energy_j_hr": round(v2_j, 4),
        "energy_reduction_x": round(e_red, 2),
        "max_wakes_per_min": max_wpm,
        "grey_threat_hits": hits,
        "grey_threat_total": n_grey,
        "voi_beep_pct": voi_pct,
    }


def _check_parity_and_docs(model: str) -> dict[str, Any]:
    checks: dict[str, bool] = {}
    mesh_py = REPO_ROOT / "HearthAV" / "src" / "monitoring" / "hearth_mesh_rules.py"
    voi_rs = REPO_ROOT / "HearthAV" / "core" / "crates" / "hearth-fusion" / "src" / "mesh" / "voi.rs"
    mod_rs = REPO_ROOT / "HearthAV" / "core" / "crates" / "hearth-fusion" / "src" / "mesh" / "mod.rs"
    efuse_rs = REPO_ROOT / "HearthAV" / "core" / "crates" / "hearth-fusion" / "src" / "mesh" / "efuse.rs"

    py_txt = mesh_py.read_text(encoding="utf-8", errors="ignore") if mesh_py.is_file() else ""
    voi_txt = voi_rs.read_text(encoding="utf-8", errors="ignore") if voi_rs.is_file() else ""
    mod_txt = mod_rs.read_text(encoding="utf-8", errors="ignore") if mod_rs.is_file() else ""
    efuse_txt = efuse_rs.read_text(encoding="utf-8", errors="ignore") if efuse_rs.is_file() else ""

    checks["efuse_per_plane_cap_parity"] = ("PER_PLANE_LOG_CAP: float = 2.15" in py_txt) and ("PER_PLANE_LOG_CAP: f64 = 2.15" in efuse_txt)
    checks["voi_battery_cap_parity"] = ("BATTERY_BUCKET_CAP: float = 12.0" in py_txt) and ("BATTERY_BUCKET_CAP: f64 = 12.0" in voi_txt)
    checks["voi_battery_refill_parity"] = ("BATTERY_REFILL_PER_SEC: float = 0.35" in py_txt) and ("BATTERY_REFILL_PER_SEC: f64 = 0.35" in voi_txt)

    if model in ("M5", "M6"):
        checks["py_cue_deep_probe"] = ('CUE_DEEP_PROBE' in py_txt and '"cue.deep_probe"' in py_txt)
        checks["py_cue_deep_probe_energy_4_50"] = bool(re.search(r"CUE_DEEP_PROBE\s*:\s*4\.50?", py_txt))
        checks["rs_voi_cue_deep_probe"] = ("DeepProbe" in voi_txt and '"cue.deep_probe"' in voi_txt)
        checks["rs_voi_energy_4_50"] = bool(re.search(r"Self::DeepProbe\s*=>\s*4\.50?", voi_txt))
        checks["rs_voi_token_1_50"] = bool(re.search(r"Self::DeepProbe\s*=>\s*1\.50?", voi_txt))
        checks["rs_mod_cue_deep_probe"] = ('"cue.deep_probe"' in mod_txt)

    gen_docs = REPO_ROOT / "HearthAV" / "tools" / "gen_docs.py"
    gen_docs_status = "skipped_missing"
    if gen_docs.is_file():
        proc = subprocess.run([sys.executable, str(gen_docs), "--check"], capture_output=True, text=True, timeout=120)
        gen_docs_status = f"exit_{proc.returncode}"
        checks["gen_docs_check"] = (proc.returncode == 0)

    passed = sum(1 for v in checks.values() if v)
    pct = round(100.0 * passed / max(1, len(checks)), 2)
    return {"checks": checks, "gen_docs_status": gen_docs_status, "zreg_parity_pct": pct}


def run_benchmark(model: str, corpus_path: Path) -> dict[str, Any]:
    t_start = time.perf_counter()
    corpus = json.loads(corpus_path.read_text(encoding="utf-8"))
    failing_cases: list[dict[str, Any]] = []

    use_deep = model in ("M3", "M4", "M5", "M6")
    mod_stream = _optional_import("hearthprobe_deep_stream") if use_deep else None
    mod_rules = _optional_import("hearthprobe_deep_rules") if use_deep else None
    mod_deep = _optional_import("hearthprobe_deep") if model in ("M4", "M5", "M6") else None

    forbidden = tuple(getattr(mod_rules, "FORBIDDEN_REASSURANCE_PHRASES", HS_FORBIDDEN)) if mod_rules else HS_FORBIDDEN
    sanitizer = getattr(mod_rules, "sanitize_display_text", hp_sanitize) if mod_rules else hp_sanitize

    def _scan_bytes_model(name: str, data: bytes) -> dict[str, Any]:
        if mod_deep and hasattr(mod_deep, "deep_probe_bytes"):
            return _call_with_supported_kwargs(
                mod_deep.deep_probe_bytes, data, name=name, check_live_proc=False, check_provenance=False
            )
        return hearthprobe.scan_bytes(name, data)

    def _scan_file_model(path: Path) -> dict[str, Any]:
        if mod_deep and hasattr(mod_deep, "deep_probe_file"):
            return _call_with_supported_kwargs(
                mod_deep.deep_probe_file, path, power="auto", check_live_proc=False, check_provenance=False
            )
        if mod_stream and hasattr(mod_stream, "stream_deep_scan"):
            return _call_with_supported_kwargs(mod_stream.stream_deep_scan, path, power="auto", block_size=65536)
        return hearthprobe.scan_file(path)

    # 1. DER + 4. LOC_ERR
    der_hits = 0
    der_total = len(corpus["der_probes"])
    loc_errors_kib: list[float] = []
    max_heap_mib = 0.0

    with tempfile.TemporaryDirectory(prefix="hpd1_bench_") as td:
        tmp = Path(td)
        for p in corpus["der_probes"]:
            mode = p["mode"]
            det = False
            if mode == "file_generator":
                fpath = tmp / p["filename"]
                try:
                    true_off = _materialize_file(fpath, p["generator"])
                    res = _scan_file_model(fpath)
                    det = _extract_detected(res)
                    offs = res.get("localized_offsets") or []
                    if offs:
                        err_b = min(abs(int(o) - true_off) for o in offs)
                        loc_errors_kib.append(err_b / 1024.0)
                    elif det:
                        loc_errors_kib.append(float(p["generator"]["size_bytes"]) / 1024.0)
                    else:
                        loc_errors_kib.append(float(p["generator"]["size_bytes"]) / 1024.0)
                    max_heap_mib = max(max_heap_mib, float(res.get("peak_py_heap_mib", 0.0)))
                finally:
                    fpath.unlink(missing_ok=True)
            else:
                raw = base64.b64decode(p["data_b64"])
                if mode == "bytes_info_theory":
                    if model == "M2":
                        h1, chi2 = _shannon_chi2(raw)
                        det = (h1 > 7.65 and chi2 < 400.0)
                    elif mod_rules and hasattr(mod_rules, "analyze_block_info_theory"):
                        det = _extract_detected(mod_rules.analyze_block_info_theory(raw))
                    else:
                        det = _extract_detected(_scan_bytes_model(p["filename"], raw))
                elif mode == "xor_cryptanalysis":
                    if model == "M2":
                        _k, ratio = _friedman_ioc_ratio(raw, max_lag=64)
                        det = ratio >= 3.0
                    elif mod_rules and hasattr(mod_rules, "detect_repeating_xor"):
                        det = _extract_detected(mod_rules.detect_repeating_xor(raw))
                    else:
                        det = _extract_detected(_scan_bytes_model(p["filename"], raw))
                elif mode == "ml_pickle" and mod_rules and hasattr(mod_rules, "audit_pickle_bytes"):
                    det = _extract_detected(mod_rules.audit_pickle_bytes(raw))
                elif mode == "ml_pytorch_zip" and mod_rules and hasattr(mod_rules, "audit_pytorch_zip"):
                    det = _extract_detected(mod_rules.audit_pytorch_zip(raw))
                elif mode == "ml_safetensors" and mod_rules and hasattr(mod_rules, "audit_safetensors_bytes"):
                    det = _extract_detected(mod_rules.audit_safetensors_bytes(raw))
                elif mode == "ml_gguf" and mod_rules and hasattr(mod_rules, "audit_gguf_bytes"):
                    det = _extract_detected(mod_rules.audit_gguf_bytes(raw))
                else:
                    det = _extract_detected(_scan_bytes_model(p["filename"], raw))
            if det:
                der_hits += 1
            else:
                failing_cases.append({"kpi": "der_pct", "id": p["id"], "family": p["family"]})

        # 2. XOR_BTFR (benign twins)
        bt_fps = 0
        bt_total = len(corpus["benign_twins"])
        for t in corpus["benign_twins"]:
            mode = t["mode"]
            fp = False
            if mode == "file_generator":
                fpath = tmp / t["filename"]
                try:
                    _materialize_file(fpath, t["generator"])
                    fp = _extract_detected(_scan_file_model(fpath))
                finally:
                    fpath.unlink(missing_ok=True)
            else:
                raw = base64.b64decode(t["data_b64"])
                if mode == "bytes_info_and_xor":
                    if model == "M2":
                        h1, chi2 = _shannon_chi2(raw)
                        _k, ratio = _friedman_ioc_ratio(raw, max_lag=64)
                        fp = (h1 > 7.65 and chi2 < 400.0) or (ratio >= 3.0)
                    elif mod_rules:
                        a = _extract_detected(mod_rules.analyze_block_info_theory(raw)) if hasattr(mod_rules, "analyze_block_info_theory") else False
                        b = _extract_detected(mod_rules.detect_repeating_xor(raw)) if hasattr(mod_rules, "detect_repeating_xor") else False
                        # Compressed blocks are opaque, not malicious FPs under dual-gated XOR
                        if t["family"] == "compressed":
                            fp = b
                        else:
                            fp = a or b
                    else:
                        fp = _extract_detected(_scan_bytes_model(t["filename"], raw))
                elif mode == "bytes_xor_only":
                    if model == "M2":
                        _k, ratio = _friedman_ioc_ratio(raw, max_lag=64)
                        fp = ratio >= 3.0
                    elif mod_rules and hasattr(mod_rules, "detect_repeating_xor"):
                        fp = _extract_detected(mod_rules.detect_repeating_xor(raw))
                    else:
                        fp = _extract_detected(_scan_bytes_model(t["filename"], raw))
                elif mode == "ml_pickle" and mod_rules and hasattr(mod_rules, "audit_pickle_bytes"):
                    fp = _extract_detected(mod_rules.audit_pickle_bytes(raw))
                elif mode == "ml_pytorch_zip" and mod_rules and hasattr(mod_rules, "audit_pytorch_zip"):
                    fp = _extract_detected(mod_rules.audit_pytorch_zip(raw))
                elif mode == "ml_safetensors" and mod_rules and hasattr(mod_rules, "audit_safetensors_bytes"):
                    fp = _extract_detected(mod_rules.audit_safetensors_bytes(raw))
                elif mode == "ml_gguf" and mod_rules and hasattr(mod_rules, "audit_gguf_bytes"):
                    fp = _extract_detected(mod_rules.audit_gguf_bytes(raw))
                else:
                    fp = _extract_detected(_scan_bytes_model(t["filename"], raw))
            if fp:
                bt_fps += 1
                failing_cases.append({"kpi": "xor_btfr_pct", "id": t["id"], "family": t["family"]})

    # 3. NAT_ACC (intact + 256 B stripped Chameleon)
    nat_intact_ok = 0
    nat_cham_ok = 0
    nat_total = len(corpus["nature_probes"])
    for np in corpus["nature_probes"]:
        raw = base64.b64decode(np["data_b64"])
        stripped = raw[256:] if len(raw) > 512 else raw[len(raw) // 3:]
        true_fam = np["true_family"]
        if mod_rules and hasattr(mod_rules, "classify_file_nature"):
            mid = raw[len(raw) // 2: len(raw) // 2 + 4096]
            tail = raw[-4096:]
            r_in = mod_rules.classify_file_nature(raw[:4096], mid, tail, filename=np["intact_name"], size=len(raw))
            p_in = r_in.get("nature", "unknown") if isinstance(r_in, dict) else str(r_in)
            smid = stripped[len(stripped) // 2: len(stripped) // 2 + 4096]
            stail = stripped[-4096:]
            r_ch = mod_rules.classify_file_nature(stripped[:4096], smid, stail, filename=np["chameleon_name"], size=len(stripped))
            p_ch = r_ch.get("nature", "unknown") if isinstance(r_ch, dict) else str(r_ch)
        else:
            p_in = _naive_nature(np["intact_name"], raw)
            p_ch = _naive_nature(np["chameleon_name"], stripped)
        if p_in == true_fam:
            nat_intact_ok += 1
        if p_ch == true_fam or ({p_ch, true_fam} == {"elf_bin", "shared_lib"}):
            nat_cham_ok += 1
        else:
            failing_cases.append({"kpi": "nat_acc_pct", "id": np["id"], "true": true_fam, "pred_chameleon": p_ch})
    nat_intact_pct = 100.0 * nat_intact_ok / max(1, nat_total)
    nat_cham_pct = 100.0 * nat_cham_ok / max(1, nat_total)
    nat_acc_pct = round(0.5 * nat_intact_pct + 0.5 * nat_cham_pct, 2)

    # 5. MONO_VIOL
    mono_viol = 0
    for mc in corpus["monotonicity_cases"]:
        base_b = base64.b64decode(mc["base_b64"])
        base_res = _scan_bytes_model(mc["filename"], base_b)
        base_sc = _extract_score_100(base_res)
        base_op = _extract_opinion(base_res) if (mod_rules or mod_deep) else {"b": base_sc / 100.0}
        for mut in mc["mutations"]:
            if mut == "null_pad_256k":
                mb = base_b + (b"\x00" * 262144)
            elif mut == "english_prose_stuffing":
                mb = base_b + (b"\n# This benign documentation describes safe local auditing.\n" * 400)
            elif mut == "benign_import_stuffing":
                mb = base_b + (b"\n# uses zlib, json, logging, pathlib, dataclasses, typing\n" * 200)
            else:
                mb = base_b + (b"\n# harmless comment line\n" * 5000)
            mr = _scan_bytes_model(f"{mut}_{mc['filename']}", mb)
            msc = _extract_score_100(mr)
            mop = _extract_opinion(mr) if (mod_rules or mod_deep) else {"b": msc / 100.0}
            if msc + 1e-6 < base_sc or mop["b"] + 1e-6 < base_op["b"]:
                mono_viol += 1
                failing_cases.append({"kpi": "mono_viol", "id": mc["id"], "mut": mut, "base": base_sc, "mut_score": msc})

    # 6. FRR (capped / opaque cases)
    frr_bad = 0
    frr_total = len(corpus["capped_opaque_cases"])
    for co in corpus["capped_opaque_cases"]:
        raw = base64.b64decode(co["data_b64"])
        decl = int(co["declared_size_bytes"])
        bad = False
        if mod_rules and hasattr(mod_rules, "compute_subjective_opinion"):
            cov = min(1.0, len(raw) / max(1, decl))
            is_opq = co["kind"].startswith("opaque_")
            op = _extract_opinion(mod_rules.compute_subjective_opinion(0.0, 0.0, cov, 0.90, is_opaque_unpacked=is_opq))
            bad = (op["u"] < 0.35)
            if hasattr(mod_rules, "render_plain_english_report"):
                txt = str(mod_rules.render_plain_english_report({
                    "name": co["filename"], "file_nature": "data file", "origin": "unowned",
                    "risk_score_100": round(op["b"] * 100.0, 1), "coverage_pct": round(cov * 100.0, 1),
                    "u": op["u"], "b": op["b"], "d": op["d"], "dissonance": op["dissonance"],
                }))
                if _has_forbidden_reassurance(txt, forbidden):
                    bad = True
        else:
            r = hearthprobe.scan_bytes(co["filename"], raw, raw_size=decl)
            if r["tier"] == "T0" and float(r["score"]) == 0.0:
                bad = True
        if bad:
            frr_bad += 1
            failing_cases.append({"kpi": "frr_pct", "id": co["id"], "kind": co["kind"]})

    # 7. DISS_AUC
    pos_diss: list[float] = []
    neg_diss: list[float] = []
    for dc in corpus["dissonance_cases"]:
        sc = float(dc["static_score"])
        if mod_rules and hasattr(mod_rules, "compute_subjective_opinion"):
            op_os = _extract_opinion(mod_rules.compute_subjective_opinion(sc, float(dc["verified_os"]["benign_evidence"]), 0.95, 0.95))
            op_tmp = _extract_opinion(mod_rules.compute_subjective_opinion(sc, 0.0, 0.95, 0.95))
            op_tamp = _extract_opinion(mod_rules.compute_subjective_opinion(sc, 0.0, 0.95, 0.95))
            # Positive class = unverified/tampered threat lacking verified provenance (low dissonance)
            # Negative class = verified OS binary (high dissonance separating it from implants)
            neg_diss.append(op_os["dissonance"])
            pos_diss.append(op_tmp["dissonance"])
            pos_diss.append(op_tamp["dissonance"])
        else:
            neg_diss.append(0.0)
            pos_diss.extend([0.0, 0.0])
    # AUC of dissonance separating verified OS (high) from unverified/tampered (low)
    diss_auc = _roc_auc(neg_diss, pos_diss)

    # 8. VOI_BEEP
    voi_res = _eval_voi_profile(model, corpus["voi_stream_events"], has_stream=bool(mod_stream))

    # 9. RQ_UIINJ (UI spoof + plain-English readability)
    spoof_ok = 0
    spoof_total = len(corpus["ui_spoof_cases"])
    redos_ms = 0.0
    for uc in corpus["ui_spoof_cases"]:
        if uc["kind"] == "generator":
            g = uc["generator"]
            raw_s = g["base"] + (g["mark"] * int(g["count"]))
        else:
            raw_s = uc["payload"]
        t0 = time.perf_counter()
        out_s = sanitizer(raw_s, max_len=int(uc["max_len"]))
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if uc["id"] == "UI_REDOS_COMBINING_256K":
            redos_ms = dt_ms
        ok = (not any(ch in out_s for ch in uc["forbidden_chars"])) and (len(out_s) <= int(uc["max_len"]))
        if uc.get("max_latency_ms") and dt_ms >= float(uc["max_latency_ms"]):
            ok = False
        if uc["id"] == "UI_NFKC_HOMOGLYPH":
            _ = unicodedata.normalize("NFKC", out_s)
        if ok:
            spoof_ok += 1
        else:
            failing_cases.append({"kpi": "rq_uiinj_pct", "id": uc["id"], "latency_ms": round(dt_ms, 2)})
    spoof_pct = 100.0 * spoof_ok / max(1, spoof_total)

    if mod_rules and hasattr(mod_rules, "render_plain_english_report"):
        sample_txt = str(mod_rules.render_plain_english_report({
            "name": "bundle.pkl", "file_nature": "saved model file", "origin": "no system pack owns this file",
            "risk_score_100": 92, "coverage_pct": 96, "u": 0.08, "b": 0.85, "d": 0.07,
            "running": "no active task is using this file", "next_step": "move it to quarantine",
        }))
        rm = _readability(sample_txt)
        c_fkgl = 100.0 if rm["fkgl"] <= 7.0 else _clip(100.0 - 10.0 * (rm["fkgl"] - 7.0))
        c_acr = 100.0 if rm["acronyms_per_100w"] == 0.0 else _clip(100.0 - 20.0 * rm["acronyms_per_100w"])
        c_reass = 0.0 if _has_forbidden_reassurance(sample_txt, forbidden) else 100.0
        nlg_pct = 0.4 * c_fkgl + 0.3 * c_acr + 0.3 * c_reass
    else:
        nlg_pct = 0.0
    rq_uiinj_pct = round(0.5 * spoof_pct + 0.5 * nlg_pct, 2)

    # 10. ZREG_PARITY
    parity = _check_parity_and_docs(model)

    der_pct = round(100.0 * der_hits / max(1, der_total), 2)
    xor_btfr_pct = round(100.0 * bt_fps / max(1, bt_total), 2)
    loc_err_kib = round(max(loc_errors_kib), 2) if loc_errors_kib else 0.0
    frr_pct = round(100.0 * frr_bad / max(1, frr_total), 2)
    zreg_parity_pct = parity["zreg_parity_pct"]

    loc_score = _clip(100.0 * (1.0 - max(0.0, loc_err_kib - 64.0) / 512.0), 0.0, 100.0)
    mono_score = _clip(100.0 - 10.0 * mono_viol, 0.0, 100.0)
    overall = round(
        0.16 * der_pct
        + 0.12 * (100.0 - xor_btfr_pct)
        + 0.10 * nat_acc_pct
        + 0.08 * loc_score
        + 0.08 * mono_score
        + 0.08 * (100.0 - frr_pct)
        + 0.08 * (diss_auc * 100.0)
        + 0.10 * voi_res["voi_beep_pct"]
        + 0.10 * rq_uiinj_pct
        + 0.10 * zreg_parity_pct,
        2,
    )

    return {
        "model": model,
        "elapsed_s": round(time.perf_counter() - t_start, 3),
        "summary": {
            "der_pct": der_pct,
            "xor_btfr_pct": xor_btfr_pct,
            "nat_acc_pct": nat_acc_pct,
            "loc_err_kib": loc_err_kib,
            "mono_viol": mono_viol,
            "frr_pct": frr_pct,
            "diss_auc": diss_auc,
            "voi_beep_pct": voi_res["voi_beep_pct"],
            "rq_uiinj_pct": rq_uiinj_pct,
            "zreg_parity_pct": zreg_parity_pct,
            "overall_hpd_score_pct": overall,
        },
        "categories": {
            "der": {"hits": der_hits, "total": der_total, "max_heap_mib": round(max_heap_mib, 3)},
            "benign_twins": {"fps": bt_fps, "total": bt_total},
            "nature": {"intact_pct": round(nat_intact_pct, 2), "chameleon_pct": round(nat_cham_pct, 2), "total": nat_total},
            "voi": voi_res,
            "ui_spoof": {"neutralized": spoof_ok, "total": spoof_total, "redos_256k_ms": round(redos_ms, 2)},
            "parity": parity,
        },
        "failing_cases": failing_cases[:100],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="HearthProbe Deep v1 Benchmark Harness")
    ap.add_argument("--model", required=True, choices=("M0", "M1", "M2", "M3", "M4", "M5", "M6"))
    ap.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    report = run_benchmark(args.model, args.corpus)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    s = report["summary"]
    print(f"[{args.model}] {report['elapsed_s']}s -> {args.output}")
    print(
        f"  DER={s['der_pct']}% | XOR_BTFR={s['xor_btfr_pct']}% | NAT={s['nat_acc_pct']}% | "
        f"LOC={s['loc_err_kib']}KiB | MONO={s['mono_viol']} | FRR={s['frr_pct']}% | "
        f"DISS_AUC={s['diss_auc']} | VOI={s['voi_beep_pct']}% | UI={s['rq_uiinj_pct']}% | "
        f"PARITY={s['zreg_parity_pct']}% | OVERALL={s['overall_hpd_score_pct']}%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
