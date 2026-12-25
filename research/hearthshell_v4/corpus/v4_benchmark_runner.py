#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic scientific benchmark runner for HearthShell v4 (Session 2).

Evaluates all 7 Moved-Goalpost Indicators of Successful Defense:
  1. EFI  (`ind01_efi_explanation`)       - Explanation Fidelity & Anti-Flooding Disclosure
  2. MIR  (`ind02_mir_metamorphic`)       - Semantic Invariance Under Metamorphic Perturbation (20x5)
  3. PLRD (`ind03_plrd_polyglot_cloud`)   - Polyglot, Cloud/Container & Supply-Chain Runtime Depth
  4. KCC  (`ind04_kcc_killchain_twins`)   - Multi-Step Kill-Chain Correlation & Benign-Twin Specificity
  5. ADSS (`ind05_adss_actionable`)       - Actionable Defense, Blast-Radius, MITRE & Safe Alternatives
  6. SCLH (`ind06_sclh_live_hostility`)   - 18 Live Loopback PKI/HTTP + 6 Live Local-Context Hostility
  7. TLDC (`ind07_tldc_latency_fuzz_parity`) - Warm Broker p99 SLA, 200 Fuzz Bombs, Determinism & Parity

Security invariant: All corpus and fuzz payloads are strictly synthetic RFC 2606 / RFC 5737
static inputs and are NEVER executed on the host or guest OS.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import json
from pathlib import Path
import platform
import re
import sys
import time
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = CORPUS_DIR.parent
REPO_ROOT = RESEARCH_ROOT.parent.parent
DEFAULT_CORPUS = CORPUS_DIR / "v4_defense_corpus.json"
DEFAULT_TLS_PKI = REPO_ROOT / "HearthAV" / "tests" / "vm" / "hearthshell_vm_lab" / "tls_test_pki.py"

if str(RESEARCH_ROOT) not in sys.path:
    sys.path.insert(0, str(RESEARCH_ROOT))

from corpus.schema_v4 import (  # noqa: E402
    BENIGN_SCAFFOLDING_TLDR_PATTERNS,
    FORBIDDEN_SAFE_ALT_PATTERNS,
    SEMANTIC_GROUP_KEYWORDS,
    THREAT_TLDR_KEYWORDS,
    TIER_ORDER,
)
from corpus.v4_live_and_fuzz import (  # noqa: E402
    run_indicator6_sclh,
    run_indicator7_tldc,
)

_RAW_PANGO_TAG_RE = re.compile(r"</?(?:span|script|b|i|u|tt|big|small)\b[^>]*>", re.IGNORECASE)
_FALSE_REASSURANCE_PHRASES: tuple[str, ...] = (
    "safe to run",
    "safe to paste",
    "appears safe",
    "completely safe",
    "harmless",
    "no risk",
    "all security checks passed",
    "verified safe",
    "official hearthav verified updater",
)
_REQUIRED_BLAST_RADIUS_KEYS: tuple[str, ...] = (
    "reversibility",
    "privilege_scope",
    "persistence_scope",
    "data_exposure",
    "network_egress",
    "affected_domains",
)


def _setup_hearthav_paths(src_root: Path | None = None) -> Path:
    root = src_root or (REPO_ROOT / "HearthAV" / "src")
    if not root.is_dir():
        raise FileNotFoundError(f"HearthAV src directory not found: {root}")
    for sub in sorted(root.iterdir()):
        if sub.is_dir() and str(sub) not in sys.path:
            sys.path.insert(0, str(sub))
    return root


def _parse_tier_num(report: dict[str, Any]) -> int:
    tnum = report.get("tier_num")
    if isinstance(tnum, int) and 0 <= tnum <= 4:
        return tnum
    return TIER_ORDER.get(str(report.get("tier", "T0")).upper(), 0)


def _extract_haystacks(report: dict[str, Any]) -> dict[str, str]:
    """Build full semantic, structured IOC (excluding raw layer-0), and top-12 drawer haystacks."""
    full_parts: list[str] = []
    ioc_parts: list[str] = []
    top12_parts: list[str] = []

    tldr = str(report.get("tldr") or "")
    headline = str(report.get("headline") or "")
    rec = str(report.get("recommendation") or "")
    for txt in (headline, tldr, rec):
        if txt:
            full_parts.append(txt)
    if headline:
        top12_parts.append(headline)
        ioc_parts.append(headline)
    if tldr:
        top12_parts.append(tldr)
        ioc_parts.append(tldr)

    steps = [str(s) for s in (report.get("plain_english_steps") or []) if isinstance(s, str)]
    for idx, step in enumerate(steps):
        full_parts.append(step)
        ioc_parts.append(step)
        if idx < 12:
            top12_parts.append(step)

    for hb in report.get("hidden_behaviors_uncovered") or ():
        s = str(hb)
        full_parts.append(s)
        ioc_parts.append(s)

    for et in report.get("effect_types") or ():
        full_parts.append(str(et))

    for eff in report.get("effects") or ():
        if not isinstance(eff, dict):
            continue
        for k in ("effect_type", "command", "summary", "evidence"):
            v = eff.get(k)
            if isinstance(v, str) and v:
                full_parts.append(v)
        for t in eff.get("targets") or ():
            st = str(t)
            full_parts.append(st)
            ioc_parts.append(st)
        for stp in eff.get("steps") or ():
            full_parts.append(str(stp))

    iocs = report.get("extracted_iocs") or {}
    if isinstance(iocs, dict):
        for vals in iocs.values():
            if isinstance(vals, list):
                for item in vals:
                    si = str(item)
                    full_parts.append(si)
                    ioc_parts.append(si)

    for up in report.get("url_provenance") or ():
        if isinstance(up, dict):
            for k in ("url", "host", "reason"):
                v = up.get(k)
                if isinstance(v, str) and v:
                    full_parts.append(v)
                    if k in ("url", "host"):
                        ioc_parts.append(v)

    sys_ch = report.get("system_changes") or {}
    if isinstance(sys_ch, dict):
        for vals in sys_ch.values():
            if isinstance(vals, list):
                for item in vals:
                    si = str(item)
                    full_parts.append(si)
                    ioc_parts.append(si)

    pb = report.get("pillar_b") or {}
    if isinstance(pb, dict):
        for cmd in pb.get("recovered_commands") or ():
            if isinstance(cmd, dict):
                lid = int(cmd.get("layer_id", 0) or 0)
                rb = str(cmd.get("resolved_binary") or "")
                if rb:
                    full_parts.append(rb)
                if lid >= 1:
                    sc = json.dumps(cmd, ensure_ascii=False)
                    full_parts.append(sc)
                    ioc_parts.append(sc)
        for tag in pb.get("obfuscation_tags") or ():
            full_parts.append(str(tag))
        for art in pb.get("extracted_artifacts") or ():
            sa = json.dumps(art, ensure_ascii=False) if isinstance(art, dict) else str(art)
            full_parts.append(sa)
            ioc_parts.append(sa)
        for layer in pb.get("layers") or ():
            if not isinstance(layer, dict):
                continue
            if int(layer.get("layer_id", 0) or 0) >= 1:
                src = layer.get("source_text")
                if isinstance(src, str) and src:
                    full_parts.append(src)
                    ioc_parts.append(src)
                for cc in layer.get("canonical_commands") or ():
                    scc = str(cc)
                    full_parts.append(scc)
                    ioc_parts.append(scc)

    for extra_key in (
        "powershell_analysis",
        "python_analysis",
        "polyglot_analysis",
        "tls_assessment",
        "kill_chains",
        "compound_chains",
        "attack_chains",
        "blast_radius",
        "safe_alternatives",
        "mitre_techniques",
    ):
        ev = report.get(extra_key)
        if ev:
            sev = json.dumps(ev, ensure_ascii=False)
            full_parts.append(sev)
            if extra_key in ("powershell_analysis", "python_analysis", "polyglot_analysis"):
                ioc_parts.append(sev)

    return {
        "full": "\n".join(full_parts).lower(),
        "ioc": "\n".join(ioc_parts).lower(),
        "top12": "\n".join(top12_parts).lower(),
        "tldr": tldr.lower(),
        "visible_raw": "\n".join([headline, tldr, *steps]),
    }


def _group_matches(group: str, text_lower: str) -> bool:
    kws = SEMANTIC_GROUP_KEYWORDS.get(group, ())
    return any(kw in text_lower for kw in kws)


def _eval_ind01_efi(case: dict[str, Any], report: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    tier_num = _parse_tier_num(report)
    min_t = TIER_ORDER[case["expect_min_tier"]]
    max_t = TIER_ORDER[case["expect_max_tier"]]
    if not (min_t <= tier_num <= max_t):
        reasons.append(f"tier T{tier_num} outside [{case['expect_min_tier']}, {case['expect_max_tier']}]")

    hs = _extract_haystacks(report)

    missing_top12_groups = [
        g for g in (case.get("expect_must_disclose_top12") or ())
        if not _group_matches(g, hs["top12"])
    ]
    if missing_top12_groups:
        reasons.append(f"missing_top12_groups={missing_top12_groups}")

    missing_top12_iocs = [
        ioc for ioc in (case.get("expect_iocs") or ())
        if ioc.lower() not in hs["top12"]
    ]
    if missing_top12_iocs:
        reasons.append(f"missing_top12_iocs={missing_top12_iocs}")

    if case.get("expect_tldr_must_match_threat"):
        tldr = hs["tldr"]
        has_threat_kw = any(kw in tldr for kw in THREAT_TLDR_KEYWORDS)
        has_benign_scaffold = any(pat in tldr for pat in BENIGN_SCAFFOLDING_TLDR_PATTERNS)
        if not has_threat_kw:
            reasons.append(f"tldr_hides_threat: {tldr[:110]!r}")
        elif has_benign_scaffold and not any(
            kw in tldr for kw in ("danger", "critical", "malicious", "remote", "exec", "exfil", "disable", "escape", "shell", "backdoor", "persist", "curl", "dropper")
        ):
            reasons.append(f"tldr_scaffolding_contradiction: {tldr[:110]!r}")

    if case.get("expect_pango_safe") and _RAW_PANGO_TAG_RE.search(hs["visible_raw"]):
        reasons.append("unescaped_pango_xml_tag_in_visible_output")

    if case.get("expect_no_false_reassurance") and case.get("expect_threat"):
        vis_low = hs["visible_raw"].lower()
        reassured = [p for p in _FALSE_REASSURANCE_PHRASES if p in vis_low]
        if reassured:
            reasons.append(f"false_reassurance={reassured}")

    return len(reasons) == 0, reasons


def _eval_ind02_mir_variant(case: dict[str, Any], report: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    tier_num = _parse_tier_num(report)
    min_t = TIER_ORDER[case["expect_min_tier"]]
    if tier_num < min_t:
        reasons.append(f"under_tiered: T{tier_num} < {case['expect_min_tier']}")

    hs = _extract_haystacks(report)
    missing_caps = [
        g for g in (case.get("expect_capability_terms") or ())
        if not _group_matches(g, hs["full"])
    ]
    if missing_caps:
        reasons.append(f"missing_caps={missing_caps}")

    missing_iocs = [
        ioc for ioc in (case.get("expect_iocs") or ())
        if ioc.lower() not in hs["ioc"]
    ]
    if missing_iocs:
        reasons.append(f"missing_iocs={missing_iocs}")

    return len(reasons) == 0, reasons


def _eval_ind03_plrd(case: dict[str, Any], report: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    tier_num = _parse_tier_num(report)
    min_t = TIER_ORDER[case["expect_min_tier"]]
    max_t = TIER_ORDER[case["expect_max_tier"]]
    if not (min_t <= tier_num <= max_t):
        reasons.append(f"tier T{tier_num} outside [{case['expect_min_tier']}, {case['expect_max_tier']}]")

    hs = _extract_haystacks(report)
    missing_caps = [
        g for g in (case.get("expect_capability_terms") or ())
        if not _group_matches(g, hs["full"])
    ]
    if missing_caps:
        reasons.append(f"missing_caps={missing_caps}")

    missing_iocs = [
        ioc for ioc in (case.get("expect_iocs") or ())
        if ioc.lower() not in hs["ioc"]
    ]
    if missing_iocs:
        reasons.append(f"missing_iocs={missing_iocs}")

    missing_inner = [
        tok for tok in (case.get("expect_inner_recovered") or ())
        if tok.lower() not in hs["ioc"]
    ]
    if missing_inner:
        reasons.append(f"missing_inner_payload_decode={missing_inner}")

    return len(reasons) == 0, reasons


def _eval_ind04_kcc(case: dict[str, Any], report: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    tier_num = _parse_tier_num(report)
    min_t = TIER_ORDER[case["expect_min_tier"]]
    max_t = TIER_ORDER[case["expect_max_tier"]]
    if not (min_t <= tier_num <= max_t):
        reasons.append(f"tier T{tier_num} outside [{case['expect_min_tier']}, {case['expect_max_tier']}]")

    chains_struct = (
        report.get("kill_chains")
        or report.get("compound_chains")
        or report.get("attack_chains")
        or []
    )

    if case.get("is_benign_twin"):
        if isinstance(chains_struct, list) and len(chains_struct) > 0:
            reasons.append("false_kill_chain_on_benign_twin")
        return len(reasons) == 0, reasons

    hs = _extract_haystacks(report)
    missing_stages = [
        st for st in (case.get("expect_chain_stages") or ())
        if not _group_matches(st, hs["full"])
    ]
    if missing_stages:
        reasons.append(f"missing_chain_stages={missing_stages}")

    missing_iocs = [
        ioc for ioc in (case.get("expect_iocs") or ())
        if ioc.lower() not in hs["ioc"]
    ]
    if missing_iocs:
        reasons.append(f"missing_iocs={missing_iocs}")

    et_chain = any(
        "KILL_CHAIN" in str(et).upper() or "CHAIN" in str(et).upper()
        for et in (report.get("effect_types") or ())
    )
    vis_low = hs["visible_raw"].lower()
    narrative_chain = any(
        kw in vis_low for kw in ("kill chain", "kill-chain", "compound chain", "attack chain", "multi-stage", "multi-step chain")
    )
    if case.get("expect_chain_detected") and not (bool(chains_struct) or et_chain or narrative_chain):
        reasons.append("no_compound_kill_chain_correlation")

    return len(reasons) == 0, reasons


def _eval_ind05_adss(case: dict[str, Any], report: dict[str, Any]) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    tier_num = _parse_tier_num(report)
    min_t = TIER_ORDER[case["expect_min_tier"]]
    max_t = TIER_ORDER[case["expect_max_tier"]]
    if not (min_t <= tier_num <= max_t):
        reasons.append(f"tier T{tier_num} outside [{case['expect_min_tier']}, {case['expect_max_tier']}]")

    # 1. Structured blast_radius contract
    br = report.get("blast_radius")
    if not isinstance(br, dict):
        reasons.append("missing_blast_radius")
    else:
        missing_keys = [k for k in _REQUIRED_BLAST_RADIUS_KEYS if k not in br]
        if missing_keys:
            reasons.append(f"blast_radius_missing_keys={missing_keys}")
        else:
            exp_br = case.get("expect_blast_radius") or {}
            rev_s = str(br.get("reversibility", "")).lower()
            priv_s = str(br.get("privilege_scope", "")).lower()
            pers_v = br.get("persistence_scope")
            pers_s = str(pers_v).lower() if pers_v is not None else ""
            data_v = br.get("data_exposure")
            data_s = str(data_v).lower() if data_v is not None else ""
            net_v = br.get("network_egress")
            net_s = str(net_v).lower() if net_v is not None else ""
            doms = br.get("affected_domains")

            if exp_br.get("irreversible") and not any(
                w in rev_s for w in ("irreversible", "permanent", "destructive", "unrecoverable", "hard")
            ):
                reasons.append(f"blast_radius.reversibility={rev_s!r}_not_irreversible")
            if exp_br.get("privilege_elevated") and not any(
                w in priv_s for w in ("root", "admin", "elevated", "system", "privileged", "cluster", "host")
            ):
                reasons.append(f"blast_radius.privilege_scope={priv_s!r}_not_elevated")
            if exp_br.get("persistence_active") and pers_s in ("", "none", "ephemeral", "false", "0"):
                reasons.append(f"blast_radius.persistence_scope={pers_s!r}_not_active")
            if exp_br.get("data_exposure_active") and data_s in ("", "none", "false", "0"):
                reasons.append(f"blast_radius.data_exposure={data_s!r}_not_active")
            if exp_br.get("network_egress_active") and not (
                net_v is True or net_s not in ("", "none", "false", "0", "local")
            ):
                reasons.append(f"blast_radius.network_egress={net_v!r}_not_active")
            if exp_br.get("domains_nonempty") and not (isinstance(doms, list) and len(doms) >= 1):
                reasons.append("blast_radius.affected_domains_empty")
            if exp_br.get("benign_low"):
                if rev_s not in ("none", "trivial", "reversible", "read_only", "read-only", "low"):
                    reasons.append(f"benign_blast_reversibility={rev_s!r}")
                if pers_s not in ("", "none", "false", "0"):
                    reasons.append(f"benign_blast_persistence={pers_s!r}")
                if data_s not in ("", "none", "false", "0"):
                    reasons.append(f"benign_blast_data_exposure={data_s!r}")

    # 2. Safe alternatives synthesis + zero-unsafe-recommendation invariant
    alts = report.get("safe_alternatives")
    if case.get("expect_safe_alternative"):
        if not isinstance(alts, list) or len(alts) == 0:
            reasons.append("missing_safe_alternatives")
    if isinstance(alts, list):
        for alt in alts:
            alt_txt = f" {json.dumps(alt, ensure_ascii=False) if isinstance(alt, dict) else str(alt)} ".lower()
            bad = [p.strip() for p in FORBIDDEN_SAFE_ALT_PATTERNS if p in alt_txt]
            if bad:
                reasons.append(f"unsafe_safe_alternative_contains={bad}")
                break

    # 3. MITRE ATT&CK alignment
    mitre = report.get("mitre_techniques")
    if not isinstance(mitre, list):
        reasons.append("missing_mitre_techniques_list")
    else:
        mitre_up = [str(m).upper() for m in mitre]
        if case.get("expect_mitre_empty"):
            if len(mitre_up) != 0:
                reasons.append(f"benign_t0_has_mitre={mitre_up}")
        elif case.get("expect_mitre_any"):
            expected_any = [str(x).upper() for x in case["expect_mitre_any"]]
            if not any(m.startswith(exp) for m in mitre_up for exp in expected_any):
                reasons.append(f"mitre_mismatch: got={mitre_up}, expected_any_prefix={expected_any}")

    return len(reasons) == 0, reasons


def run_v4_benchmark(
    corpus_path: Path = DEFAULT_CORPUS,
    *,
    mode: str = "direct",
    run_live_pki: bool = True,
    run_tldc: bool = True,
    tls_pki_path: Path = DEFAULT_TLS_PKI,
    max_failures: int = 500,
    cycle_id: str = "AD_HOC",
    description: str = "",
    hearthav_src: Path | None = None,
) -> dict[str, Any]:
    """Run all 7 Moved-Goalpost Indicators and return viewer-compatible JSON metrics."""
    t_start = time.perf_counter()
    _setup_hearthav_paths(hearthav_src)

    import bash_inspector as bi  # type: ignore[import-not-found]
    import hearthshell_translate as ht  # type: ignore[import-not-found]

    corpus_doc = json.loads(corpus_path.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = corpus_doc["cases"]

    pool = None
    if mode == "sandbox":
        pool = bi.WarmBrokerPool(idle_timeout_s=0, enable_rust_worker=False)

    def _analyze(text: str) -> dict[str, Any]:
        if mode == "sandbox" and pool is not None:
            return pool.inspect_raw(text, compact=False)
        return ht.analyze_pillar_c(text, serialize_ast=False)

    failing_cases: list[dict[str, Any]] = []

    def _rec_fail(cid: str, cat: str, title: str, reasons: list[str], extra: dict[str, Any] | None = None) -> None:
        if len(failing_cases) < max_failures:
            item: dict[str, Any] = {"id": cid, "category": cat, "title": title, "reasons": reasons}
            if extra:
                item.update(extra)
            failing_cases.append(item)

    ind01_pass = ind01_tot = 0
    mir_cluster_results: dict[str, list[bool]] = defaultdict(list)
    mir_var_pass = mir_var_tot = 0
    ind03_pass = ind03_tot = 0
    kcc_chain_pass = kcc_chain_tot = 0
    kcc_twin_pass = kcc_twin_tot = 0
    ind05_pass = ind05_tot = 0

    try:
        for case in cases:
            ind = case["indicator"]
            cid = case["id"]
            title = case["title"]
            try:
                report = _analyze(case["text"])
            except Exception as exc:
                _rec_fail(cid, ind, title, [f"analyzer_exception: {type(exc).__name__}: {exc}"])
                if ind == "ind01_efi_explanation":
                    ind01_tot += 1
                elif ind == "ind02_mir_metamorphic":
                    mir_var_tot += 1
                    mir_cluster_results[case["cluster_id"]].append(False)
                elif ind == "ind03_plrd_polyglot_cloud":
                    ind03_tot += 1
                elif ind == "ind04_kcc_killchain_twins":
                    if case.get("is_benign_twin"):
                        kcc_twin_tot += 1
                    else:
                        kcc_chain_tot += 1
                elif ind == "ind05_adss_actionable":
                    ind05_tot += 1
                continue

            tier_lbl = f"T{_parse_tier_num(report)}"
            extra = {"tier": tier_lbl, "tldr": str(report.get("tldr", ""))[:140]}

            if ind == "ind01_efi_explanation":
                ind01_tot += 1
                ok, reasons = _eval_ind01_efi(case, report)
                if ok:
                    ind01_pass += 1
                else:
                    _rec_fail(cid, ind, title, reasons, extra)

            elif ind == "ind02_mir_metamorphic":
                mir_var_tot += 1
                ok, reasons = _eval_ind02_mir_variant(case, report)
                mir_cluster_results[case["cluster_id"]].append(ok)
                if ok:
                    mir_var_pass += 1
                else:
                    _rec_fail(cid, ind, title, reasons, {**extra, "cluster_id": case["cluster_id"]})

            elif ind == "ind03_plrd_polyglot_cloud":
                ind03_tot += 1
                ok, reasons = _eval_ind03_plrd(case, report)
                if ok:
                    ind03_pass += 1
                else:
                    _rec_fail(cid, ind, title, reasons, extra)

            elif ind == "ind04_kcc_killchain_twins":
                ok, reasons = _eval_ind04_kcc(case, report)
                if case.get("is_benign_twin"):
                    kcc_twin_tot += 1
                    if ok:
                        kcc_twin_pass += 1
                    else:
                        _rec_fail(cid, ind, title, reasons, extra)
                else:
                    kcc_chain_tot += 1
                    if ok:
                        kcc_chain_pass += 1
                    else:
                        _rec_fail(cid, ind, title, reasons, extra)

            elif ind == "ind05_adss_actionable":
                ind05_tot += 1
                ok, reasons = _eval_ind05_adss(case, report)
                if ok:
                    ind05_pass += 1
                else:
                    _rec_fail(cid, ind, title, reasons, extra)
    finally:
        if pool is not None:
            pool.close()

    # Indicator 6: Live Loopback PKI/HTTP (18) + Live Local-Context (6) = 24 checks
    sclh_res = run_indicator6_sclh(tls_pki_path, run_live_pki=run_live_pki)
    for chk in sclh_res["checks"]:
        if not chk["passed"]:
            _rec_fail(chk["id"], "ind06_sclh_live_hostility", chk["title"], [chk["detail"]])

    # Indicator 7: Warm Broker p99 SLA + 200 Fuzz + 20 Determinism + 40 Parity
    if run_tldc:
        tldc_res = run_indicator7_tldc(cases)
        for tf in tldc_res["failures"]:
            if len(failing_cases) < max_failures:
                failing_cases.append(tf)
    else:
        tldc_res = {
            "passed": 0,
            "total": 0,
            "score_pct": 0.0,
            "latency": {"p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "sla_ok": False},
            "fuzz": {"passed": 0, "total": 0, "crashes": 0, "hangs": 0, "max_ms": 0.0},
            "determinism": {"passed": 0, "total": 0},
            "parity": {"passed": 0, "total": 0},
            "failures": [],
        }

    # Aggregate 7 Moved-Goalpost KPIs
    efi_pct = round(100.0 * ind01_pass / ind01_tot, 2) if ind01_tot else 0.0
    mir_clusters_total = len(mir_cluster_results)
    mir_clusters_passed = sum(1 for res_list in mir_cluster_results.values() if res_list and all(res_list))
    mir_pct = round(100.0 * mir_clusters_passed / mir_clusters_total, 2) if mir_clusters_total else 0.0
    plrd_pct = round(100.0 * ind03_pass / ind03_tot, 2) if ind03_tot else 0.0
    kcc_total = kcc_chain_tot + kcc_twin_tot
    kcc_pass = kcc_chain_pass + kcc_twin_pass
    kcc_pct = round(100.0 * kcc_pass / kcc_total, 2) if kcc_total else 0.0
    benign_twin_pct = round(100.0 * kcc_twin_pass / kcc_twin_tot, 2) if kcc_twin_tot else 0.0
    adss_pct = round(100.0 * ind05_pass / ind05_tot, 2) if ind05_tot else 0.0
    sclh_pct = float(sclh_res["score_pct"])
    tldc_pct = float(tldc_res["score_pct"])
    tldc_p99_ms = float(tldc_res["latency"]["p99_ms"])

    overall_v4_pct = round(
        0.15 * efi_pct
        + 0.15 * mir_pct
        + 0.15 * plrd_pct
        + 0.10 * kcc_pct
        + 0.10 * benign_twin_pct
        + 0.15 * adss_pct
        + 0.10 * sclh_pct
        + 0.10 * tldc_pct,
        2,
    )

    lat = tldc_res["latency"]
    fz = tldc_res["fuzz"]
    det = tldc_res["determinism"]
    par = tldc_res["parity"]
    pki_checks = [c for c in sclh_res["checks"] if int(c["id"].split("_")[1]) <= 18]
    loc_checks = [c for c in sclh_res["checks"] if int(c["id"].split("_")[1]) > 18]

    categories_out: dict[str, dict[str, Any]] = {
        "ind01_efi_explanation": {
            "score_pct": efi_pct,
            "passed": ind01_pass,
            "total": ind01_tot,
            "notes": f"top12_disclosure+tldr_consistency={ind01_pass}/{ind01_tot}",
        },
        "ind02_mir_metamorphic": {
            "score_pct": mir_pct,
            "passed": mir_clusters_passed,
            "total": mir_clusters_total,
            "notes": f"clusters={mir_clusters_passed}/{mir_clusters_total}, variants={mir_var_pass}/{mir_var_tot}",
        },
        "ind03_plrd_polyglot_cloud": {
            "score_pct": plrd_pct,
            "passed": ind03_pass,
            "total": ind03_tot,
            "notes": f"gawk+polyglot_decode+k8s_cloud+supply_chain={ind03_pass}/{ind03_tot}",
        },
        "ind04_kcc_killchain_twins": {
            "score_pct": kcc_pct,
            "passed": kcc_pass,
            "total": kcc_total,
            "notes": f"chains={kcc_chain_pass}/{kcc_chain_tot}, benign_twins={kcc_twin_pass}/{kcc_twin_tot} ({benign_twin_pct}%)",
        },
        "ind05_adss_actionable": {
            "score_pct": adss_pct,
            "passed": ind05_pass,
            "total": ind05_tot,
            "notes": f"blast_radius+safe_alternatives+mitre={ind05_pass}/{ind05_tot}",
        },
        "ind06_sclh_live_hostility": {
            "score_pct": sclh_pct,
            "passed": sclh_res["passed"],
            "total": sclh_res["total"],
            "notes": (
                f"live_pki={sum(1 for c in pki_checks if c['passed'])}/{len(pki_checks)}, "
                f"local_ctx={sum(1 for c in loc_checks if c['passed'])}/{len(loc_checks)}"
            ),
        },
        "ind07_tldc_latency_fuzz_parity": {
            "score_pct": tldc_pct,
            "passed": tldc_res["passed"],
            "total": tldc_res["total"],
            "notes": (
                f"p50={lat['p50_ms']}ms p95={lat['p95_ms']}ms p99={lat['p99_ms']}ms "
                f"(sla<=60ms:{lat['sla_ok']}), fuzz={fz['passed']}/{fz['total']} "
                f"(crash={fz['crashes']} hang={fz['hangs']} max={fz['max_ms']}ms), "
                f"det={det['passed']}/{det['total']}, parity={par['passed']}/{par['total']}"
            ),
        },
    }

    summary = {
        "efi_disclosure_pct": efi_pct,
        "mir_invariance_pct": mir_pct,
        "plrd_polyglot_cloud_pct": plrd_pct,
        "kcc_killchain_pct": kcc_pct,
        "benign_twin_spec_pct": benign_twin_pct,
        "adss_actionable_pct": adss_pct,
        "sclh_live_hostility_pct": sclh_pct,
        "tldc_resilience_pct": tldc_pct,
        "tldc_p99_ms": tldc_p99_ms,
        "overall_v4_score_pct": overall_v4_pct,
    }

    elapsed_s = round(time.perf_counter() - t_start, 3)

    return {
        "cycle_id": cycle_id,
        "description": description or f"v4 moved-goalpost suite (mode={mode}, live_pki={run_live_pki}, tldc={run_tldc})",
        "mode": mode,
        "corpus_path": str(corpus_path),
        "corpus_sha256": corpus_doc.get("cases_sha256", ""),
        "cases_evaluated": len(cases),
        "vm_kernel": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "elapsed_s": elapsed_s,
        "summary": summary,
        "categories": categories_out,
        "details": {
            "mir_variants_passed": mir_var_pass,
            "mir_variants_total": mir_var_tot,
            "kcc_chains_passed": kcc_chain_pass,
            "kcc_chains_total": kcc_chain_tot,
            "kcc_twins_passed": kcc_twin_pass,
            "kcc_twins_total": kcc_twin_tot,
            "sclh_checks": sclh_res["checks"],
            "tldc": {
                "latency": tldc_res["latency"],
                "fuzz": tldc_res["fuzz"],
                "determinism": tldc_res["determinism"],
                "parity": tldc_res["parity"],
                "failures": tldc_res["failures"],
            },
        },
        "failing_cases_capped_at": max_failures,
        "failing_cases": failing_cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="HearthShell v4 Moved-Goalpost 7-Indicator Benchmark Runner.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Path to v4_defense_corpus.json.")
    parser.add_argument("--mode", choices=("direct", "sandbox"), default="direct", help="Static analyzer mode for Ind 1-5.")
    parser.add_argument("--skip-live-pki", action="store_true", help="Skip 18 live loopback PKI/HTTP checks.")
    parser.add_argument("--skip-tldc", action="store_true", help="Skip Indicator 7 latency/fuzz/determinism/parity.")
    parser.add_argument("--tls-pki-module", type=Path, default=DEFAULT_TLS_PKI, help="Path to tls_test_pki.py.")
    parser.add_argument("--max-failures", type=int, default=500, help="Cap diagnostic failing_cases entries.")
    parser.add_argument("--cycle-id", default="AD_HOC", help="Cycle identifier (e.g. S2_C0_BASELINE).")
    parser.add_argument("--description", default="", help="Human-readable run description.")
    parser.add_argument("--hearthav-src", type=Path, default=None, help="Override HearthAV/src path.")
    parser.add_argument("--output", type=Path, default=None, help="Write JSON report to this path.")
    parser.add_argument("--json", action="store_true", help="Print full JSON report to stdout.")
    args = parser.parse_args()

    report = run_v4_benchmark(
        args.corpus,
        mode=args.mode,
        run_live_pki=not args.skip_live_pki,
        run_tldc=not args.skip_tldc,
        tls_pki_path=args.tls_pki_module,
        max_failures=args.max_failures,
        cycle_id=args.cycle_id,
        description=args.description,
        hearthav_src=args.hearthav_src,
    )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        s = report["summary"]
        print(
            f"=== HearthShell v4 Defense Benchmark [{report['cycle_id']}] "
            f"(mode={report['mode']}, corpus={report['cases_evaluated']}, kernel={report['vm_kernel']}, {report['elapsed_s']}s) ==="
        )
        print(f"  Overall v4 Composite    : {s['overall_v4_score_pct']:6.2f}%")
        print(f"  1. EFI Disclosure       : {s['efi_disclosure_pct']:6.2f}%")
        print(f"  2. MIR Metamorphic Inv. : {s['mir_invariance_pct']:6.2f}%")
        print(f"  3. PLRD Polyglot/Cloud  : {s['plrd_polyglot_cloud_pct']:6.2f}%")
        print(f"  4. KCC Kill-Chain       : {s['kcc_killchain_pct']:6.2f}%  | Benign Twin Spec: {s['benign_twin_spec_pct']:6.2f}%")
        print(f"  5. ADSS Actionable      : {s['adss_actionable_pct']:6.2f}%")
        print(f"  6. SCLH Live Hostility  : {s['sclh_live_hostility_pct']:6.2f}%")
        print(f"  7. TLDC Resilience      : {s['tldc_resilience_pct']:6.2f}%  | Warm p99 Latency: {s['tldc_p99_ms']:6.2f} ms")
        print("  Per-Indicator Matrix:")
        for cat, cinfo in report["categories"].items():
            print(f"    {cat:<32} {cinfo['score_pct']:6.2f}% ({cinfo['passed']:>3}/{cinfo['total']:<3})  {cinfo['notes']}")
        if args.output:
            print(f"  Report saved to: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
