# SPDX-License-Identifier: GPL-2.0-only
"""Unified HearthAudit v1 S0/S1/S2 runner, CIRS selector & Elder reporter (H10).

Orchestrates Tier-S0 static census, CIRS-coupled selective live probe runs
across D2/D3/D4/D7/D8/D9/D10/D11/D12, live ``AM-70`` oracle-independence
calculation, dual-scope Axiom A1-A10 aggregation, schema validation, and a
sanitized plain-English Markdown summary for ordinary users and elders.

Pure Python 3 stdlib only. Zero ``eval``, ``exec``, ``shell=True``, ``pickle``.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Mapping, Sequence

from . import (
    meta_audit,
    probes_detection,
    probes_langsec,
    probes_safety_ux,
    schema,
    static_census,
    stats,
)

ALL_DOMAINS: tuple[str, ...] = tuple(f"D{i}" for i in range(1, 13))
AUTOMATED_DOMAINS: tuple[str, ...] = (
    "D2", "D3", "D4", "D7", "D8", "D9", "D10", "D11", "D12",
)

SUBSYSTEM_DOMAIN_MAP: dict[str, tuple[str, ...]] = {
    "bash_inspector": ("D2", "D10"),
    "scanning_engines": ("D2", "D4", "D9"),
    "monitoring_response": ("D2", "D3", "D10"),
    "audit_policy_orch": ("D7", "D10"),
    "integrity_substrate": ("D7", "D8", "D10"),
    "desktop_ux": ("D10",),
    "ui_primitives": ("D10",),
    "offline_boot_rescue": ("D8", "D10"),
    "hearth_immune": ("D2", "D8"),
    "legacy_kernel_confinement": ALL_DOMAINS,
    "unified_core_bpf": ALL_DOMAINS,
    "build_release_qa": ("D11",),
}

_DANGEROUS_URI_RE = re.compile(r"\b(?:javascript|vbscript|data)\s*:", re.IGNORECASE)
_BIDI_ZW_RE = re.compile(
    r"[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]"
)
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")


def _strip_ansi_linear(text: str) -> str:
    """Strip CSI, OSC, DCS, SOS, PM, APC, and C1 escape sequences in O(n) with no length cap."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        # String-terminated sequences: OSC/DCS/SOS/PM/APC (ESC ] P X ^ _ or C1 equivalents).
        if (ch == "\x1b" and nxt in "]PX^_") or ch in "\x90\x98\x9d\x9e\x9f":
            i += 2 if ch == "\x1b" else 1
            while i < n:
                c = text[i]
                if c in "\x07\x9c":
                    i += 1
                    break
                if c == "\x1b" and i + 1 < n and text[i + 1] == "\\":
                    i += 2
                    break
                i += 1
            continue
        # CSI sequences: ESC [ or C1 0x9b.
        if (ch == "\x1b" and nxt == "[") or ch == "\x9b":
            i += 2 if ch == "\x1b" else 1
            while i < n and 0x20 <= ord(text[i]) <= 0x3F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        # Two-byte / Fe ESC escapes.
        if ch == "\x1b":
            i += 1
            while i < n and 0x20 <= ord(text[i]) <= 0x2F:
                i += 1
            if i < n and 0x40 <= ord(text[i]) <= 0x7E:
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _sanitize_md_text(value: Any, *, max_len: int = 240) -> str:
    """Strip ANSI/OSC, Bidi/zero-width controls, HTML/Pango markup, and Markdown link spoofs."""
    text = "" if value is None else str(value)
    text = _strip_ansi_linear(text).replace("\x1b", "")
    text = _BIDI_ZW_RE.sub("", text)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CTRL_RE.sub("", text)
    text = _DANGEROUS_URI_RE.sub("[blocked-scheme]:", text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = (
        text.replace("[", "&#91;")
        .replace("]", "&#93;")
        .replace("(", "&#40;")
        .replace(")", "&#41;")
    )
    text = " ".join(text.split())
    if len(text) > max_len:
        text = text[: max_len - 3].rstrip() + "..."
    return text


def _load_cirs_router(repo_root: Path) -> Any:
    tools_dir = str(Path(repo_root).resolve() / "HearthAV" / "tools")
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    from arch import cirs_router

    return cirs_router


def _load_graph_safe(repo_root: Path) -> dict[str, Any]:
    gpath = Path(repo_root).resolve() / "HearthAV" / "docs" / "generated" / "codebase_graph.json"
    try:
        data = schema.read_bounded_json(gpath, max_bytes=16 * 1024 * 1024, max_depth=32)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _has_ctrl_char(raw: str) -> bool:
    """Return True if raw string contains any ASCII control character (< 32 or DEL)."""
    return any(ord(c) < 32 or ord(c) == 127 for c in raw)


def _has_unsafe_diff_path(raw_files: Sequence[str], root: Path) -> bool:
    """Detect ASCII control chars, absolute paths outside repo root, or escaping '..' traversals."""
    resolved_root = root.resolve()
    for raw in raw_files:
        if _has_ctrl_char(raw):
            return True
        norm = raw.strip().replace("\\", "/")
        if not norm:
            continue
        if Path(norm).is_absolute():
            try:
                Path(norm).resolve().relative_to(resolved_root)
            except ValueError:
                return True
            continue
        segs = [s for s in norm.split("/") if s and s != "."]
        in_hearth = bool(segs and segs[0] == "HearthAV")
        depth = 0
        for seg in segs:
            depth += -1 if seg == ".." else 1
            if depth < 0 or (in_hearth and seg == ".." and depth == 0):
                return True
    return False


def select_domains_for_diff(files: Sequence[str], repo_root: Path) -> dict[str, Any]:
    """Select minimal live probe domains for a changed file list via CIRS Tier 0-3."""
    root = Path(repo_root).resolve()
    raw_files = [str(f) for f in files if f and (_has_ctrl_char(str(f)) or str(f).strip())]
    if _has_unsafe_diff_path(raw_files, root):
        return {
            "tier": 3,
            "tier_label": "Tier 3 (Critical: Unsafe/escaping path fail-closed)",
            "subsystems": [],
            "selected_domains": sorted(ALL_DOMAINS),
            "run_s0_only": False,
            "fast_selective": False,
            "requires_full_s1": True,
            "reasons": ["Unsafe or escaping path routed fail-closed to full S1"],
        }

    cirs_router = _load_cirs_router(root)
    graph = _load_graph_safe(root)
    manifest = cirs_router.load_manifest_safe(root, graph)
    route = cirs_router.route_files(raw_files, graph, manifest=manifest, repo_root=root)
    tier = int(route["tier"])
    subs = list(route.get("subsystems", []))
    has_ui_asset = any("system/ui/" in f.replace("\\", "/") for f in raw_files)

    if tier >= 3:
        selected = sorted(ALL_DOMAINS)
        return {
            "tier": tier,
            "tier_label": route.get("tier_label", "Tier 3"),
            "subsystems": subs,
            "selected_domains": selected,
            "run_s0_only": False,
            "fast_selective": False,
            "requires_full_s1": True,
            "reasons": list(route.get("reasons", [])),
        }
    if tier == 2:
        doms: set[str] = {"D11", "D12"}
        for sid in subs:
            doms.update(SUBSYSTEM_DOMAIN_MAP.get(sid, ()))
        if len(doms) == 2:
            doms.update(("D2", "D4", "D10"))
        return {
            "tier": tier,
            "tier_label": route.get("tier_label", "Tier 2"),
            "subsystems": subs,
            "selected_domains": sorted(doms),
            "run_s0_only": False,
            "fast_selective": False,
            "requires_full_s1": False,
            "reasons": list(route.get("reasons", [])),
        }
    if tier == 1:
        doms = {"D11"}
        for sid in subs:
            doms.update(SUBSYSTEM_DOMAIN_MAP.get(sid, ()))
        return {
            "tier": tier,
            "tier_label": route.get("tier_label", "Tier 1"),
            "subsystems": subs,
            "selected_domains": sorted(doms),
            "run_s0_only": False,
            "fast_selective": True,
            "requires_full_s1": False,
            "reasons": list(route.get("reasons", [])),
        }
    if has_ui_asset:
        return {
            "tier": max(1, tier),
            "tier_label": route.get("tier_label", "Tier 1 (UI Asset)"),
            "subsystems": subs or ["ui_primitives"],
            "selected_domains": ["D10", "D11"],
            "run_s0_only": False,
            "fast_selective": True,
            "requires_full_s1": False,
            "reasons": list(route.get("reasons", [])) + ["UI asset change triggers D10 display checks"],
        }
    return {
        "tier": tier,
        "tier_label": route.get("tier_label", "Tier 0"),
        "subsystems": subs,
        "selected_domains": ["D11"],
        "run_s0_only": True,
        "fast_selective": True,
        "requires_full_s1": False,
        "reasons": list(route.get("reasons", [])),
    }


def _repro_hash(metric_id: str, payload: Any) -> str:
    raw = json.dumps({"id": metric_id, "payload": payload}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _normalize_static_entry(
    raw: Mapping[str, Any], cat_meta: Mapping[str, Any]
) -> dict[str, Any]:
    """Ensure static_census entries satisfy all 14 REQUIRED_EVIDENCE_KEYS."""
    mid = str(cat_meta["id"])
    val = float(raw["value"])
    lo = min(float(raw["ci_low"]), val)
    hi = max(float(raw["ci_high"]), val)
    details = dict(raw.get("details") or {})
    return {
        "id": mid,
        "domain_id": str(cat_meta["domain_id"]),
        "oracle_id": str(raw["oracle_id"]),
        "oracle_trust_boundary": str(raw["oracle_trust_boundary"]),
        "falsifier_h0": str(cat_meta["null_hypothesis"]),
        "sample_size": int(raw["sample_size"]),
        "value": round(val, 6),
        "ci_low": round(lo, 6),
        "ci_high": round(hi, 6),
        "epistemic_u": round(float(raw["epistemic_u"]), 6),
        "is_veto": bool(cat_meta["is_veto"]),
        "target_pass": bool(raw["target_pass"]),
        "veto_pass": bool(raw["veto_pass"]),
        "reproducibility_hash": _repro_hash(mid, details),
        "evidence_note": str(raw.get("evidence_note", "")),
        "details": details,
    }


def _unmeasured_entry(cat_meta: Mapping[str, Any]) -> dict[str, Any]:
    mid = str(cat_meta["id"])
    is_ext = mid in schema.EXTERNAL_REQUIRED_METRICS
    reason = "external_hw_wild_or_human_required" if is_ext else "not_executed_in_this_tier"
    return {
        "id": mid,
        "domain_id": str(cat_meta["domain_id"]),
        "oracle_id": "unmeasured",
        "oracle_trust_boundary": str(cat_meta["oracle_trust_boundary"]),
        "falsifier_h0": str(cat_meta["null_hypothesis"]),
        "sample_size": 0,
        "value": 0.0,
        "ci_low": 0.0,
        "ci_high": 0.0,
        "epistemic_u": 1.0,
        "is_veto": bool(cat_meta["is_veto"]),
        "target_pass": False,
        "veto_pass": True,
        "reproducibility_hash": _repro_hash(mid, {"status": reason}),
        "evidence_note": reason,
        "details": {"status": reason},
    }


def _compute_am70_oica(
    measured: Mapping[str, dict[str, Any]], cat_meta: Mapping[str, Any]
) -> dict[str, Any]:
    """Compute live AM-70 Oracle Independence Coverage Audit over measured metrics."""
    n = len(measured)
    independent = sum(
        1
        for entry in measured.values()
        if entry.get("oracle_trust_boundary") != "same_process_self_report"
    )
    veto_self = sum(
        1
        for entry in measured.values()
        if entry.get("is_veto") and entry.get("oracle_trust_boundary") == "same_process_self_report"
    )
    ratio = (independent / n) if n else 1.0
    details = {
        "measured_count": n,
        "independent_count": independent,
        "veto_self_reported_count": veto_self,
    }
    return {
        "id": "AM-70",
        "domain_id": str(cat_meta["domain_id"]),
        "oracle_id": "hearthaudit_schema_oica_checker",
        "oracle_trust_boundary": str(cat_meta["oracle_trust_boundary"]),
        "falsifier_h0": str(cat_meta["null_hypothesis"]),
        "sample_size": n,
        "value": round(ratio, 6),
        "ci_low": round(ratio, 6),
        "ci_high": round(ratio, 6),
        "epistemic_u": 0.0,
        "is_veto": bool(cat_meta["is_veto"]),
        "target_pass": (veto_self == 0 and ratio >= 0.85),
        "veto_pass": (veto_self == 0),
        "reproducibility_hash": _repro_hash("AM-70", details),
        "evidence_note": (
            f"{independent}/{n} measured metrics use non-self-reported trust boundaries "
            f"(veto_self_reported={veto_self})."
        ),
        "details": details,
    }


def _resolve_active_domains(
    tier: str,
    domains: Sequence[str] | None,
    diff_files: Sequence[str] | None,
    repo_root: Path,
) -> tuple[set[str], dict[str, Any] | None]:
    routing = None
    if diff_files is not None:
        routing = select_domains_for_diff(diff_files, repo_root)
        active = set(routing["selected_domains"])
    elif domains is not None:
        active = {str(d).strip().upper() for d in domains if str(d).strip()}
        if not active:
            raise ValueError("domains must contain at least one valid domain ID (D1..D12)")
        invalid = sorted(active - set(ALL_DOMAINS))
        if invalid:
            raise ValueError(
                f"Unknown domain ID(s): {', '.join(invalid)} (valid: {', '.join(ALL_DOMAINS)})"
            )
    elif tier.upper() == "S0":
        active = {"D11"}
    else:
        active = set(AUTOMATED_DOMAINS)
    return active, routing


def _collect_live_probes(
    root: Path,
    active_domains: set[str],
    eff_mc: int,
    eff_tail: int,
    measured: dict[str, dict[str, Any]],
) -> tuple[int, int, dict[str, Any] | None]:
    """Run selected live probe modules and merge domain-filtered metrics."""
    probe_pass = probe_total = 0
    elder_btfr: dict[str, Any] | None = None

    if active_domains & {"D2", "D3"}:
        det = probes_detection.run_detection_probes(root, mc_trials=eff_mc)
        elder_btfr = det["elder_btfr"]
        probe_pass += int(det["probe_pass"])
        probe_total += int(det["probe_total"])
        for mid, entry in det["domain_metrics"].items():
            if entry["domain_id"] in active_domains:
                measured[mid] = entry

    if active_domains & {"D4", "D9"}:
        ls = probes_langsec.run_langsec_probes(root, tail_samples=eff_tail)
        probe_pass += int(ls["probe_pass"])
        probe_total += int(ls["probe_total"])
        for mid, entry in ls["domain_metrics"].items():
            if entry["domain_id"] in active_domains:
                measured[mid] = entry

    run_safety_ux = bool(active_domains & {"D7", "D8", "D10"})
    if run_safety_ux:
        sx = probes_safety_ux.run_safety_ux_probes(root)
        probe_pass += int(sx["probe_pass"])
        probe_total += int(sx["probe_total"])
        for mid, entry in sx["domain_metrics"].items():
            if entry["domain_id"] in active_domains:
                measured[mid] = entry

    return probe_pass, probe_total, elder_btfr


def run_audit(
    repo_root: Path,
    *,
    tier: str = "S1",
    domains: Sequence[str] | None = None,
    diff_files: Sequence[str] | None = None,
    sessions_root: Path | None = None,
    mc_trials: int = 1000,
    tail_samples: int = 300,
) -> dict[str, Any]:
    """Execute unified S0/S1/S2 HearthAudit run and return validated evidence bundle."""
    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    eff_tier = str(tier).upper()
    if eff_tier not in ("S0", "S1", "S2"):
        raise ValueError(f"Unsupported audit tier: {tier!r}")

    catalog = schema.load_catalog()
    cat_map = {m["id"]: m for m in catalog["metrics"]}
    active_domains, routing = _resolve_active_domains(eff_tier, domains, diff_files, root)
    fast_sel = bool(routing and routing.get("fast_selective"))
    eff_mc = min(mc_trials, 300) if fast_sel else mc_trials
    eff_tail = max(300, tail_samples)

    measured: dict[str, dict[str, Any]] = {}
    census = static_census.run_static_census(root)
    for mid, raw in census["metrics"].items():
        if mid in cat_map:
            measured[mid] = _normalize_static_entry(raw, cat_map[mid])

    run_live = eff_tier in ("S1", "S2") and not bool(routing and routing.get("run_s0_only"))
    probe_pass, probe_total, elder_btfr = (
        _collect_live_probes(root, active_domains, eff_mc, eff_tail, measured)
        if run_live
        else (0, 0, None)
    )
    meta_summary = (
        meta_audit.scan_research_sessions(Path(sessions_root))
        if sessions_root is not None and "D12" in active_domains
        else None
    )
    if "AM-70" in cat_map:
        measured["AM-70"] = _compute_am70_oica(measured, cat_map["AM-70"])

    all_entries = [
        measured[m["id"]] if m["id"] in measured else _unmeasured_entry(m)
        for m in catalog["metrics"]
    ]
    agg = stats.dual_scope_aggregate(all_entries)
    now_utc = _dt.datetime.now(_dt.timezone.utc)
    repro_payload = {
        "census": census["reproducibility_hash"],
        "tier": eff_tier,
        "domains": sorted(active_domains),
        "metrics": {e["id"]: e["reproducibility_hash"] for e in all_entries},
    }
    bundle: dict[str, Any] = {
        "schema_version": 1,
        "bundle_id": f"hearthaudit-{eff_tier.lower()}-{now_utc.strftime('%Y%m%dT%H%M%SZ')}",
        "generated_at_utc": now_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tier": eff_tier,
        "selected_domains": sorted(active_domains),
        "routing": routing,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        "reproducibility_hash": hashlib.sha256(
            json.dumps(repro_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "metrics": all_entries,
        "measured_count": len(measured),
        "total_metrics": len(all_entries),
        "coverage_pct": round(len(measured) / max(1, len(all_entries)) * 100.0, 2),
        "probe_pass": probe_pass,
        "probe_total": probe_total,
        "elder_btfr": elder_btfr,
        "architecture_health": census["architecture_health"],
        "known_open_divergences": census["known_open_divergences"],
        "meta_audit_summary": meta_summary,
        "verdict_summary": agg,
        "global_72_verdict": agg["global_72_verdict"],
        "automated_scope_verdict": agg["automated_scope_verdict"],
        "mean_epistemic_u": agg["mean_epistemic_u"],
        "automated_mean_epistemic_u": agg["automated_mean_epistemic_u"],
    }
    bundle["schema_errors"] = schema.validate_evidence_bundle(bundle, catalog, strict_external=True)
    return bundle


def render_elder_report(bundle: Mapping[str, Any]) -> str:
    """Render a warm, jargon-free, sanitized Markdown report for ordinary users."""
    bid = _sanitize_md_text(bundle.get("bundle_id", "unknown-run"), max_len=96)
    tier = _sanitize_md_text(bundle.get("tier", "S1"), max_len=16)
    auto_v = _sanitize_md_text(bundle.get("automated_scope_verdict", "UNKNOWN"), max_len=48)
    glob_v = _sanitize_md_text(bundle.get("global_72_verdict", "UNKNOWN"), max_len=48)
    by_id = {
        str(e.get("id", "")): e
        for e in (bundle.get("metrics") or [])
        if isinstance(e, Mapping)
    }

    def _status_line(mid: str, label: str) -> str:
        entry = by_id.get(mid)
        if not entry or float(entry.get("epistemic_u", 1.0)) >= 1.0:
            return f"- {label}: Not tested in this run."
        ok = bool(entry.get("veto_pass")) and bool(entry.get("target_pass"))
        word = "Passed" if ok else "Needs review"
        note = _sanitize_md_text(entry.get("evidence_note", ""), max_len=180)
        return f"- {label}: **{word}** ({note})"

    elder_info = bundle.get("elder_btfr")
    if isinstance(elder_info, Mapping):
        alerts = int(elder_info.get("total_alerts", 0))
        checked = int(elder_info.get("total_checked", 0))
        q1 = (
            f"None of the {checked} everyday tasks we checked triggered a false alarm."
            if alerts == 0
            else f"{alerts} out of {checked} everyday tasks triggered an unexpected alert and need review."
        )
    else:
        q1 = "Everyday false-alarm checks were not part of this quick run."

    ext_ids = sorted(schema.EXTERNAL_REQUIRED_METRICS)
    measured = int(bundle.get("measured_count", 0))
    total = int(bundle.get("total_metrics", 72))
    unmeasured_labels = _sanitize_md_text(", ".join(ext_ids), max_len=120)

    lines = [
        f"# HearthAV Safety Check Summary ({bid})",
        "",
        f"Check level: **{tier}** | Automated check result: **{auto_v}** | Overall 72-check status: **{glob_v}**",
        "",
        "## 1. Are everyday tasks safe from false alarms?",
        q1,
        "",
        "## 2. Are HearthAV's core protections working on this computer?",
        _status_line("AM-38", "System service permissions"),
        _status_line("AM-42", "Tamper-evident activity log"),
        _status_line("AM-57", "Safe alert text display"),
        _status_line("AM-58", "Secret-leak protection"),
        _status_line("AM-59", "Assistant safety guardrails"),
        "",
        "## 3. Can a quarantined file be safely put back?",
        _status_line("AM-65", "Quarantine undo & exact file restore"),
        "",
        "## 4. What has NOT been proven yet?",
        (
            f"This run directly tested **{measured} of {total}** safety checks on this machine. "
            "It cannot prove real-world malware detection, long-term battery impact, physical "
            "hardware behavior, or how ordinary people experience alerts over weeks of use. "
            f"Those external checks ({unmeasured_labels}) stay marked as not yet proven until "
            "separate real-world studies are completed."
        ),
    ]
    return "\n".join(lines) + "\n"
