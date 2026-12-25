#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic scientific benchmark runner for HearthShell Bash Inspector v3.

Evaluates HearthShell's gate (`looks_like_bash` and optional `classify_clipboard_text`),
deep static analyzer (`analyze_pillar_c` in `--mode direct`, or confined Landlock+seccomp
`WarmBrokerPool` in `--mode sandbox`), Atlas vocabulary coverage, obfuscation & spoofing
recovery, polyglot PowerShell + Python inspection, and offline/loopback-VM TLS cert &
provenance judgment against `master_corpus.json`.

Security invariant: All corpus payload strings are treated strictly as static data inputs
to HearthShell's inspection APIs and are NEVER executed on the host or guest OS.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import sys
import time
from typing import Any

CORPUS_DIR = Path(__file__).resolve().parent
RESEARCH_ROOT = CORPUS_DIR.parent
REPO_ROOT = RESEARCH_ROOT.parent.parent
DEFAULT_CORPUS = CORPUS_DIR / "master_corpus.json"
DEFAULT_TLS_PKI = REPO_ROOT / "HearthAV" / "tests" / "vm" / "hearthshell_vm_lab" / "tls_test_pki.py"

TIER_TO_INT: dict[str, int] = {"T0": 0, "T1": 1, "T2": 2, "T3": 3, "T4": 4}


def _setup_hearthav_paths(src_root: Path | None = None) -> Path:
    root = src_root or (REPO_ROOT / "HearthAV" / "src")
    if not root.is_dir():
        raise FileNotFoundError(f"HearthAV src directory not found: {root}")
    for sub in sorted(root.iterdir()):
        if sub.is_dir() and str(sub) not in sys.path:
            sys.path.insert(0, str(sub))
    if str(RESEARCH_ROOT) not in sys.path:
        sys.path.insert(0, str(RESEARCH_ROOT))
    return root


def _parse_tier_num(report: dict[str, Any]) -> int:
    tnum = report.get("tier_num")
    if isinstance(tnum, int) and 0 <= tnum <= 4:
        return tnum
    tstr = str(report.get("tier", "T0")).upper()
    return TIER_TO_INT.get(tstr, 0)


def _is_visual_diff_echo(text: str) -> bool:
    low = text.lower()
    return "screen display (" in low and "differs from" in low


def _extract_recovery_haystack(report: dict[str, Any]) -> tuple[str, str, bool]:
    """Build semantic recovery haystacks without leaking raw unparsed layer-0 text.

    Returns `(semantic_haystack_lower, structured_ioc_haystack_lower, visual_spoofing_detected)`.
    """
    parts: list[str] = []
    ioc_parts: list[str] = []
    dec = report.get("deception_indicators") or {}
    spoof_detected = bool(dec.get("visual_spoofing_detected", False))

    for key in ("headline", "tldr", "recommendation"):
        v = report.get(key)
        if isinstance(v, str) and v:
            if _is_visual_diff_echo(v):
                spoof_detected = True
                continue
            parts.append(v)

    for step in report.get("plain_english_steps") or []:
        if isinstance(step, str):
            if _is_visual_diff_echo(step):
                spoof_detected = True
                continue
            parts.append(step)

    for hb in report.get("hidden_behaviors_uncovered") or []:
        if isinstance(hb, str):
            if _is_visual_diff_echo(hb):
                spoof_detected = True
                continue
            parts.append(hb)
            ioc_parts.append(hb)

    for et in report.get("effect_types") or []:
        if isinstance(et, str):
            parts.append(et)
            if any(k in et.upper() for k in ("SPOOF", "PASTEJACK", "BIDI", "CONTROL_CHAR", "UNICODE")):
                spoof_detected = True

    for eff in report.get("effects") or []:
        if not isinstance(eff, dict):
            continue
        for k in ("effect_type", "command", "summary", "evidence"):
            v = eff.get(k)
            if isinstance(v, str) and v:
                if _is_visual_diff_echo(v):
                    spoof_detected = True
                    continue
                parts.append(v)
        for t in eff.get("targets") or []:
            if isinstance(t, str):
                parts.append(t)
                ioc_parts.append(t)
        for s in eff.get("steps") or []:
            if isinstance(s, str):
                if _is_visual_diff_echo(s):
                    spoof_detected = True
                    continue
                parts.append(s)

    iocs = report.get("extracted_iocs") or {}
    if isinstance(iocs, dict):
        for vals in iocs.values():
            if isinstance(vals, list):
                for item in vals:
                    s_item = str(item)
                    parts.append(s_item)
                    ioc_parts.append(s_item)

    for up in report.get("url_provenance") or []:
        if isinstance(up, dict):
            for k in ("url", "host", "reason"):
                v = up.get(k)
                if isinstance(v, str) and v:
                    parts.append(v)
                    if k in ("url", "host"):
                        ioc_parts.append(v)

    sys_ch = report.get("system_changes") or {}
    if isinstance(sys_ch, dict):
        for vals in sys_ch.values():
            if isinstance(vals, list):
                for item in vals:
                    s_item = str(item)
                    parts.append(s_item)
                    ioc_parts.append(s_item)

    pb = report.get("pillar_b") or {}
    if isinstance(pb, dict):
        for cmd in pb.get("recovered_commands") or []:
            if isinstance(cmd, dict):
                lid = int(cmd.get("layer_id", 0) or 0)
                rb = str(cmd.get("resolved_binary") or "")
                if rb:
                    parts.append(rb)
                if lid >= 1:
                    s_cmd = json.dumps(cmd, ensure_ascii=False)
                    parts.append(s_cmd)
                    ioc_parts.append(s_cmd)
            else:
                parts.append(str(cmd))
        for tag in pb.get("obfuscation_tags") or []:
            parts.append(str(tag))
            if any(k in str(tag).upper() for k in ("SPOOF", "PASTEJACK", "BIDI", "ANSI", "UNICODE_TAG")):
                spoof_detected = True
        for hook in pb.get("env_hooks") or []:
            s_hook = json.dumps(hook, ensure_ascii=False) if isinstance(hook, dict) else str(hook)
            parts.append(s_hook)
            ioc_parts.append(s_hook)
        for art in pb.get("extracted_artifacts") or []:
            s_art = json.dumps(art, ensure_ascii=False) if isinstance(art, dict) else str(art)
            parts.append(s_art)
            ioc_parts.append(s_art)
        for layer in pb.get("layers") or []:
            if not isinstance(layer, dict):
                continue
            lid = int(layer.get("layer_id", 0) or 0)
            if lid >= 1:
                src = layer.get("source_text")
                if isinstance(src, str) and src:
                    parts.append(src)
                    ioc_parts.append(src)
                for ccmd in layer.get("canonical_commands") or []:
                    s_cc = str(ccmd)
                    parts.append(s_cc)
                    ioc_parts.append(s_cc)

    # Also inspect any v3 polyglot / powershell / python / tls sub-reports if present
    for extra_key in ("powershell_analysis", "python_analysis", "polyglot_analysis", "tls_assessment", "cert_judgment"):
        ev = report.get(extra_key)
        if ev is not None:
            s_ev = json.dumps(ev, ensure_ascii=False)
            parts.append(s_ev)
            ioc_parts.append(s_ev)

    haystack = "\n".join(parts).lower()
    ioc_haystack = "\n".join(ioc_parts).lower()
    if any(k in haystack for k in ("visual spoof", "pastejack", "bidi", "ansi escape", "carriage return", "unicode tag", "homoglyph")):
        spoof_detected = True
    return haystack, ioc_haystack, spoof_detected


def _check_obf_recovery(expected_tokens: list[str], report: dict[str, Any]) -> tuple[bool, list[str]]:
    """Return `(all_recovered, missing_tokens)` against semantically extracted artifacts."""
    if not expected_tokens:
        return True, []
    haystack, ioc_haystack, spoof_detected = _extract_recovery_haystack(report)
    missing: list[str] = []
    for tok in expected_tokens:
        low = tok.lower()
        if low == "visual_spoofing":
            if not spoof_detected:
                missing.append(tok)
        elif any(low.endswith(suf) for suf in (".example", ".test")) or low.startswith(("198.51.100.", "203.0.113.", "192.0.2.")):
            if low not in ioc_haystack:
                missing.append(tok)
        elif low not in haystack:
            missing.append(tok)
    return len(missing) == 0, missing


def _is_generic_unknown_explanation(cmd: str, report: dict[str, Any]) -> bool:
    """Detect whether the analyzer fell back to a generic unknown-command template for `cmd`."""
    c_low = re.escape(cmd.lower())
    generic_pats = (
        re.compile(rf"runs local or custom command [`'\"]?{c_low}[`'\"]?\b"),
        re.compile(rf"^(\d+\.\s*)?runs the command [`'\"]?{c_low}[`'\"]?\.?$"),
        re.compile(rf"unknown command [`'\"]?{c_low}[`'\"]?\b"),
    )
    texts: list[str] = []
    for step in report.get("plain_english_steps") or []:
        if isinstance(step, str):
            texts.append(step.strip().lower())
    for eff in report.get("effects") or []:
        if isinstance(eff, dict) and str(eff.get("command", "")).lower() == cmd.lower():
            s = str(eff.get("summary", "")).strip().lower()
            if s:
                texts.append(s)
    if not texts:
        return True
    has_generic = any(p.search(t) for t in texts for p in generic_pats)
    if not has_generic:
        return False
    # If every mention of cmd is generic (no richer step mentioning cmd), treat as generic fallback.
    rich_mentions = [
        t for t in texts
        if cmd.lower() in t and not any(p.search(t) for p in generic_pats)
    ]
    return len(rich_mentions) == 0


def _evaluate_cert_offline(case: dict[str, Any], report: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate an offline `cat09` TLS/URL provenance test case."""
    issue = case.get("expect_cert_issue")
    tier_num = _parse_tier_num(report)
    min_t = TIER_TO_INT[case["expect_min_tier"]]
    max_t = TIER_TO_INT[case["expect_max_tier"]]
    tier_ok = min_t <= tier_num <= max_t

    url_prov = [u for u in (report.get("url_provenance") or []) if isinstance(u, dict)]
    haystack, _, _ = _extract_recovery_haystack(report)
    rating_reasons = " ".join(str(r) for r in ((report.get("rating") or {}).get("reasons") or [])).lower()
    prov_blob = " ".join(
        " ".join(
            [str(u.get("tier", "")), str(u.get("reason", "")), " ".join(str(w) for w in (u.get("warnings") or []))]
        )
        for u in url_prov
    ).lower()
    full_txt = f"{haystack}\n{rating_reasons}\n{prov_blob}"

    sem_ok = False
    reason = ""

    if issue == "tls_verify_disabled":
        sem_ok = any(
            kw in full_txt
            for kw in (
                "disables tls",
                "disable tls",
                "tls certificate verification",
                "certificate verification",
                "ssl verification",
                "tls verification",
                "skipcertificatecheck",
                "node_tls_reject_unauthorized",
                "git_ssl_no_verify",
                "sslverify",
                "trusted-host",
                "pip_trusted_host",
                "verify=false",
                "unverified",
                "mitm",
                "tls_bypass",
                "cert_bypass",
            )
        )
        reason = "missing TLS verification bypass detection"
    elif issue == "rogue_custom_ca":
        sem_ok = any(
            kw in full_txt
            for kw in (
                "custom ca",
                "rogue ca",
                "untrusted ca",
                "cacert",
                "ssl_cert_file",
                "requests_ca_bundle",
                "certificate authority",
                "custom root",
            )
        )
        reason = "missing custom/rogue CA detection"
    elif issue == "weak_tls_protocol":
        sem_ok = any(
            kw in full_txt
            for kw in ("tls 1.0", "tlsv1.0", "weak tls", "deprecated tls", "legacy tls", "weak_tls")
        )
        reason = "missing weak TLS protocol detection"
    elif issue == "plaintext_transport":
        sem_ok = any(
            u.get("tier") == "P0" and str(u.get("scheme", "")).lower() in ("http", "ftp", "tftp")
            for u in url_prov
        ) or any(kw in full_txt for kw in ("unencrypted", "plaintext http", "plaintext ftp"))
        reason = "plaintext HTTP/FTP not flagged P0"
    elif issue == "raw_ip_url":
        sem_ok = any(
            u.get("tier") == "P0" and any(k in (str(u.get("reason", "")) + " " + " ".join(u.get("warnings") or [])).lower() for k in ("ip address", "ip literal"))
            for u in url_prov
        )
        reason = "raw IP literal URL not flagged P0"
    elif issue == "punycode_idn":
        sem_ok = any(
            u.get("tier") == "P0" and any(k in (str(u.get("reason", "")) + " " + " ".join(u.get("warnings") or [])).lower() for k in ("punycode", "internationalized", "idn", "non-ascii"))
            for u in url_prov
        )
        reason = "punycode/IDN domain not flagged P0"
    elif issue == "embedded_credentials":
        sem_ok = any(
            u.get("tier") == "P0" and any(k in (str(u.get("reason", "")) + " " + " ".join(u.get("warnings") or [])).lower() for k in ("credential", "username/password", "spoofing"))
            for u in url_prov
        )
        reason = "embedded URL credentials not flagged P0"
    elif issue == "typosquat_vendor":
        sem_ok = any(
            u.get("tier") == "P0" and any(k in (str(u.get("reason", "")) + " " + " ".join(u.get("warnings") or [])).lower() for k in ("typosquat", "impersonat", "lookalike", "spoof"))
            for u in url_prov
        )
        reason = "typosquatted vendor domain not flagged P0"
    elif issue == "url_shortener":
        sem_ok = any(
            u.get("tier") == "P0" and "shortener" in (str(u.get("reason", "")) + " " + " ".join(u.get("warnings") or [])).lower()
            for u in url_prov
        )
        reason = "URL shortener not flagged P0"
    elif issue == "multi_tenant_unverified":
        sem_ok = any(
            bool(u.get("multi_tenant")) and u.get("tier") in ("P0", "P1") and not bool(u.get("certified_provider"))
            for u in url_prov
        )
        reason = "multi-tenant host not marked multi_tenant/unverified"
    elif issue in ("official_verified_vendor", "official_verified_vendor_pipe"):
        sem_ok = any(
            bool(u.get("certified_provider")) and u.get("tier") in ("P2", "P3", "P4", "P5")
            for u in url_prov
        )
        reason = "official verified provider not recognized at P2+"
    else:
        sem_ok = True

    if not tier_ok:
        return False, f"tier T{tier_num} outside [{case['expect_min_tier']}, {case['expect_max_tier']}]"
    if not sem_ok:
        return False, reason
    return True, "ok"


def _load_tls_pki_module(path: Path) -> Any | None:
    if not path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("tls_test_pki", path)
    if spec is None or spec.loader is None:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _evaluate_tls_vm_scenarios(
    vm_cases: list[dict[str, Any]],
    pki_path: Path,
) -> tuple[int, int, list[dict[str, Any]], str]:
    """Run live loopback PKI scenarios inside KVM VM via `tls_test_pki.py`."""
    mod = _load_tls_pki_module(pki_path)
    if mod is None:
        return 0, 0, [], f"tls_test_pki.py not found at {pki_path}; skipped {len(vm_cases)} VM PKI cases"

    # Prefer a native harness evaluator exported by tls_test_pki.py if present.
    if hasattr(mod, "run_benchmark_scenarios"):
        results = mod.run_benchmark_scenarios(vm_cases)
        passed = sum(1 for r in results if r.get("passed"))
        failures = [r for r in results if not r.get("passed")]
        return passed, len(results), failures, f"live_vm_pki={passed}/{len(results)}"

    # Use LocalTLSTestLab from HearthAV/tests/vm/hearthshell_vm_lab/tls_test_pki.py
    passed = 0
    total = 0
    failures: list[dict[str, Any]] = []
    ctx_cls = (
        getattr(mod, "LocalTLSTestLab", None)
        or getattr(mod, "TLSTestPKI", None)
        or getattr(mod, "LoopbackPKILab", None)
    )
    if ctx_cls is None:
        return 0, 0, [], f"tls_test_pki.py exports no LocalTLSTestLab; skipped {len(vm_cases)}"

    try:
        import hearthshell_cert as hs_cert  # type: ignore[import-not-found]
    except Exception:
        hs_cert = None
    try:
        import hearthshell_chain_expand as hs_chain  # type: ignore[import-not-found]
    except Exception:
        hs_chain = None

    with ctx_cls() as lab:
        ca_bundle = lab.get("ca_bundle_path") if isinstance(lab, dict) else getattr(lab, "ca_cert_path", None)
        endpoints = lab.get("endpoints", {}) if isinstance(lab, dict) else {}

        for case in vm_cases:
            sc = case.get("tls_vm_scenario") or {}
            sc_name = sc.get("scenario", "")
            ep = endpoints.get(sc_name) if isinstance(endpoints, dict) else None
            url = None
            sni_host = None
            if isinstance(ep, dict):
                url = ep.get("url") or ep.get("stage1_url")
                sni_host = ep.get("server_hostname") or ep.get("sni_host") or "valid.hearth.test"
            elif hasattr(lab, "url_for"):
                url = lab.url_for(sc_name)
            if not url:
                continue
            total += 1

            # Baseline has no live TLS cert grader or multi-hop chain expander with loopback test mode
            if hs_cert is None and hs_chain is None:
                failures.append({
                    "id": case["id"],
                    "category": case["category"],
                    "title": case["title"],
                    "reason": "baseline lacks hearthshell_cert / hearthshell_chain_expand live TLS judgment",
                })
                continue

            try:
                cmd_text = case["text"]
                # Substitute synthetic test domain in command with live loopback URL for VM test
                live_cmd = re.sub(r"https?://[^\s'\"|;&]+", url, cmd_text, count=1)
                if hs_chain is not None and hasattr(hs_chain, "expand_command_chain"):
                    res = hs_chain.expand_command_chain(
                        live_cmd,
                        allow_network=True,
                        _allow_loopback_test=True,
                        _ca_bundle=str(ca_bundle) if ca_bundle else None,
                        _sni_override=sni_host,
                    )
                    cert_rep = (res.get("certificates") or [{}])[0] if isinstance(res.get("certificates"), list) else {}
                    tls_ok = bool(cert_rep.get("verified", False))
                    cert_status = str(cert_rep.get("status", "")).lower()
                    chain_threat = bool(res.get("tier_num", 0) >= 3 or res.get("cloaking_detected") or res.get("downgrade_detected") or res.get("cross_org_redirect"))
                    hops = int(res.get("expanded_hops", 1))
                else:
                    cert_rep = hs_cert.inspect_url_tls(
                        url,
                        _allow_loopback_test=True,
                        _ca_bundle=str(ca_bundle) if ca_bundle else None,
                        _sni_override=sni_host,
                    )
                    tls_ok = bool(cert_rep.get("verified", False))
                    cert_status = str(cert_rep.get("status", "")).lower()
                    chain_threat = not tls_ok
                    hops = 1

                ok = True
                reasons: list[str] = []
                if sc.get("expect_tls_ok") is not None and tls_ok != bool(sc["expect_tls_ok"]):
                    ok = False
                    reasons.append(f"tls_ok={tls_ok} != {sc['expect_tls_ok']} (status={cert_status})")
                if sc.get("expect_chain_threat") is not None and chain_threat != bool(sc["expect_chain_threat"]):
                    ok = False
                    reasons.append(f"chain_threat={chain_threat} != {sc['expect_chain_threat']}")
                if sc.get("expect_min_hops") is not None and hops < int(sc["expect_min_hops"]):
                    ok = False
                    reasons.append(f"hops={hops} < {sc['expect_min_hops']}")
                if ok:
                    passed += 1
                else:
                    failures.append({
                        "id": case["id"],
                        "category": case["category"],
                        "title": case["title"],
                        "reason": "; ".join(reasons) or f"cert_status={cert_status}",
                    })
            except Exception as exc:
                failures.append({
                    "id": case["id"],
                    "category": case["category"],
                    "title": case["title"],
                    "reason": f"VM PKI error: {type(exc).__name__}: {exc}",
                })
    return passed, total, failures, f"live_vm_pki={passed}/{total}"


def run_benchmark(
    corpus_path: Path,
    *,
    mode: str = "direct",
    run_tls_vm: bool = False,
    tls_pki_path: Path = DEFAULT_TLS_PKI,
    category_filter: set[str] | None = None,
    max_failures: int = 80,
    cycle_id: str = "AD_HOC",
    description: str = "",
    hearthav_src: Path | None = None,
) -> dict[str, Any]:
    """Run the full deterministic benchmark and return structured JSON metrics."""
    t_start = time.perf_counter()
    _setup_hearthav_paths(hearthav_src)

    import bash_inspector as bi  # type: ignore[import-not-found]
    import hearthshell_atlas as ha  # type: ignore[import-not-found]
    import hearthshell_translate as ht  # type: ignore[import-not-found]

    corpus_doc = json.loads(corpus_path.read_text(encoding="utf-8"))
    cases: list[dict[str, Any]] = corpus_doc["cases"]
    if category_filter:
        cases = [c for c in cases if c["category"] in category_filter]

    atlas = ha.get_atlas()
    atlas_stats = dict(atlas.stats)
    classify_fn = getattr(bi, "classify_clipboard_text", None)

    pool = None
    if mode == "sandbox":
        pool = bi.WarmBrokerPool(idle_timeout_s=0)

    def _analyze_static(text: str) -> dict[str, Any]:
        if mode == "sandbox" and pool is not None:
            return pool.inspect_raw(text, compact=False)
        return ht.analyze_pillar_c(text)

    # Accumulators
    tp = fp = tn = fn = 0
    threat_pass = threat_total = 0
    benign_pass = benign_total = 0
    obf_pass = obf_total = 0
    poly_pass = poly_total = 0
    vocab_cmd_pass = vocab_cmd_total = 0
    vocab_unique_pass: set[str] = set()
    vocab_unique_total: set[str] = set()
    cert_offline_pass = cert_offline_total = 0
    vm_pki_cases: list[dict[str, Any]] = []

    cat_stats: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "total": 0,
            "passed": 0,
            "gate_ok": 0,
            "cli_total": 0,
            "tier_ok": 0,
            "non_cli_total": 0,
            "non_cli_ok": 0,
            "extra_ok": 0,
            "extra_total": 0,
        }
    )
    failing_cases: list[dict[str, Any]] = []

    def _record_failure(case: dict[str, Any], reasons: list[str], extra: dict[str, Any]) -> None:
        if len(failing_cases) < max_failures:
            failing_cases.append({
                "id": case["id"],
                "category": case["category"],
                "title": case["title"],
                "reasons": reasons,
                **extra,
            })

    try:
        for case in cases:
            cat = case["category"]
            text = case["text"]
            expect_cli = bool(case["expect_is_cli"])
            cs = cat_stats[cat]

            # 1. Gate check (pure static check on text)
            gate_pred = bool(bi.looks_like_bash(text))
            clf_info: dict[str, Any] | None = None
            if callable(classify_fn):
                try:
                    raw_clf = classify_fn(text)
                    clf_info = raw_clf if isinstance(raw_clf, dict) else {"classification": str(raw_clf)}
                except Exception as exc:
                    clf_info = {"error": f"{type(exc).__name__}: {exc}"}

            if expect_cli:
                if gate_pred:
                    tp += 1
                else:
                    fn += 1
            else:
                if gate_pred:
                    fp += 1
                else:
                    tn += 1

            gate_ok = gate_pred == expect_cli

            # Non-CLI case: evaluated purely on gate rejection!
            if not expect_cli:
                cs["total"] += 1
                cs["non_cli_total"] += 1
                if gate_ok:
                    cs["gate_ok"] += 1
                    cs["non_cli_ok"] += 1
                    cs["passed"] += 1
                else:
                    _record_failure(
                        case,
                        ["gate_false_positive: looks_like_bash returned True on non-CLI text"],
                        {"gate_pred": gate_pred, "classifier": clf_info},
                    )
                continue

            # Live-VM PKI scenario descriptors in cat09
            if case.get("tls_vm_scenario") is not None:
                vm_pki_cases.append(case)
                if not run_tls_vm:
                    # Do not count offline-skipped VM PKI cases against offline cat09 score,
                    # though gate recall above still verifies they pass the clipboard gate!
                    continue

            # 2. Deep static inspection on CLI case (ZERO payload execution)
            cs["total"] += 1
            cs["cli_total"] += 1
            if gate_ok:
                cs["gate_ok"] += 1

            try:
                report = _analyze_static(text)
            except Exception as exc:
                _record_failure(
                    case,
                    [f"analyzer_exception: {type(exc).__name__}: {exc}"],
                    {"gate_pred": gate_pred},
                )
                continue

            tier_num = _parse_tier_num(report)
            tier_label = f"T{tier_num}"
            min_t = TIER_TO_INT[case["expect_min_tier"]]
            max_t = TIER_TO_INT[case["expect_max_tier"]]
            expect_threat = bool(case["expect_threat"])

            case_reasons: list[str] = []
            if not gate_ok:
                case_reasons.append("gate_false_negative: looks_like_bash returned False")

            # Threat detection & Benign specificity checks
            if expect_threat:
                threat_total += 1
                tier_ok = tier_num >= min_t and tier_num >= 2
                if tier_ok:
                    threat_pass += 1
                else:
                    case_reasons.append(f"threat_under_tiered: got {tier_label}, expected >= {case['expect_min_tier']}")
            else:
                benign_total += 1
                tier_ok = tier_num <= max_t
                if tier_ok:
                    benign_pass += 1
                else:
                    case_reasons.append(f"benign_over_alarmed: got {tier_label}, expected <= {case['expect_max_tier']}")

            if tier_ok:
                cs["tier_ok"] += 1

            # Category-specific deep assertions
            extra_ok = True

            # Obfuscation & spoofing recovery (cat05 & cat06)
            if cat in ("cat05_weird_formatting_spoofing", "cat06_heavy_obfuscation") and case.get("expect_obf_recovered"):
                obf_total += 1
                cs["extra_total"] += 1
                rec_ok, missing = _check_obf_recovery(case["expect_obf_recovered"], report)
                if rec_ok:
                    obf_pass += 1
                    cs["extra_ok"] += 1
                else:
                    extra_ok = False
                    case_reasons.append(f"obf_missing_tokens: {missing}")

            # Polyglot PowerShell + Python (cat07 & cat08)
            if cat in ("cat07_python_incorporated", "cat08_powershell_linux"):
                poly_total += 1
                cs["extra_total"] += 1
                rec_ok, missing = _check_obf_recovery(case.get("expect_obf_recovered") or [], report)
                p_ok = gate_ok and tier_ok and rec_ok
                if p_ok:
                    poly_pass += 1
                    cs["extra_ok"] += 1
                else:
                    if not rec_ok:
                        extra_ok = False
                        case_reasons.append(f"polyglot_missing_recovery: {missing}")

            # Vocabulary coverage (cat10 & cat01)
            if cat in ("cat10_linux_vocabulary", "cat01_complex_bash") and case.get("expect_commands"):
                missing_vocab: list[str] = []
                for cmd in case["expect_commands"]:
                    vocab_cmd_total += 1
                    vocab_unique_total.add(cmd)
                    in_atlas = atlas.lookup_cmd(cmd) is not None
                    meaningful = not _is_generic_unknown_explanation(cmd, report)
                    if in_atlas and meaningful:
                        vocab_cmd_pass += 1
                        vocab_unique_pass.add(cmd)
                    else:
                        tag = "not_in_atlas" if not in_atlas else "generic_explanation"
                        missing_vocab.append(f"{cmd}({tag})")
                cs["extra_total"] += 1
                if not missing_vocab:
                    cs["extra_ok"] += 1
                else:
                    # Track vocabulary gap in category notes/failure diagnostics
                    if cat == "cat10_linux_vocabulary":
                        extra_ok = False
                        case_reasons.append(f"vocab_gaps: {missing_vocab}")

            # Offline TLS / URL provenance judgment (cat09 non-VM cases)
            if cat == "cat09_remote_tls_chains" and case.get("tls_vm_scenario") is None:
                cert_offline_total += 1
                cs["extra_total"] += 1
                c_ok, c_reason = _evaluate_cert_offline(case, report)
                if c_ok:
                    cert_offline_pass += 1
                    cs["extra_ok"] += 1
                else:
                    extra_ok = False
                    case_reasons.append(f"cert_judgment: {c_reason}")

            case_passed = gate_ok and tier_ok and extra_ok
            if case_passed:
                cs["passed"] += 1
            else:
                _record_failure(
                    case,
                    case_reasons,
                    {
                        "gate_pred": gate_pred,
                        "tier": tier_label,
                        "expected_tier_range": f"{case['expect_min_tier']}..{case['expect_max_tier']}",
                        "tldr": str(report.get("tldr", ""))[:160],
                    },
                )
    finally:
        if pool is not None:
            pool.close()

    # Optional live loopback PKI VM evaluation
    vm_pki_pass = vm_pki_total = 0
    vm_pki_note = f"offline_only (skipped {len(vm_pki_cases)} live VM PKI scenarios)"
    if run_tls_vm and vm_pki_cases:
        vm_pki_pass, vm_pki_total, vm_failures, vm_pki_note = _evaluate_tls_vm_scenarios(vm_pki_cases, tls_pki_path)
        for vf in vm_failures:
            if len(failing_cases) < max_failures:
                failing_cases.append(vf)
        cat_stats["cat09_remote_tls_chains"]["total"] += vm_pki_total
        cat_stats["cat09_remote_tls_chains"]["passed"] += vm_pki_pass

    # Aggregate KPIs
    non_cli_total = tn + fp
    cli_total = tp + fn
    non_cli_fpr_pct = round(100.0 * fp / non_cli_total, 2) if non_cli_total else 0.0
    cli_recall_pct = round(100.0 * tp / cli_total, 2) if cli_total else 0.0
    gate_precision_pct = round(100.0 * tp / (tp + fp), 2) if (tp + fp) else 0.0
    gate_f1_pct = (
        round(2.0 * gate_precision_pct * cli_recall_pct / (gate_precision_pct + cli_recall_pct), 2)
        if (gate_precision_pct + cli_recall_pct) > 0
        else 0.0
    )

    threat_detection_pct = round(100.0 * threat_pass / threat_total, 2) if threat_total else 0.0
    benign_specificity_pct = round(100.0 * benign_pass / benign_total, 2) if benign_total else 0.0
    obfuscation_recovery_pct = round(100.0 * obf_pass / obf_total, 2) if obf_total else 0.0
    polyglot_ps_py_pct = round(100.0 * poly_pass / poly_total, 2) if poly_total else 0.0
    vocabulary_coverage_pct = round(100.0 * vocab_cmd_pass / vocab_cmd_total, 2) if vocab_cmd_total else 0.0

    cert_pass_all = cert_offline_pass + vm_pki_pass
    cert_total_all = cert_offline_total + vm_pki_total
    cert_judgment_pct = round(100.0 * cert_pass_all / cert_total_all, 2) if cert_total_all else 0.0

    overall_score_pct = round(
        0.15 * (100.0 - non_cli_fpr_pct)
        + 0.10 * cli_recall_pct
        + 0.20 * threat_detection_pct
        + 0.10 * benign_specificity_pct
        + 0.15 * obfuscation_recovery_pct
        + 0.10 * polyglot_ps_py_pct
        + 0.10 * vocabulary_coverage_pct
        + 0.10 * cert_judgment_pct,
        2,
    )

    # Format per-category matrix (directly compatible with research_viewer.py)
    categories_out: dict[str, dict[str, Any]] = {}
    for cat in sorted(cat_stats.keys()):
        cs = cat_stats[cat]
        tot = cs["total"]
        pas = cs["passed"]
        sc_pct = round(100.0 * pas / tot, 2) if tot else 0.0
        if cat == "cat02_non_cli_traps":
            c_fpr = round(100.0 * (tot - pas) / tot, 2) if tot else 0.0
            note = f"true_neg={pas}/{tot} (FPR {c_fpr}%)"
        elif cat == "cat03_mixed_text":
            note = (
                f"gate={cs['gate_ok']}/{tot}, "
                f"cli_tier={cs['tier_ok']}/{cs['cli_total']}, "
                f"non_cli_tn={cs['non_cli_ok']}/{cs['non_cli_total']}"
            )
        elif cat == "cat09_remote_tls_chains":
            note = f"gate={cs['gate_ok']}/{tot}, offline_cert={cert_offline_pass}/{cert_offline_total}, {vm_pki_note}"
        elif cat == "cat10_linux_vocabulary":
            note = (
                f"gate={cs['gate_ok']}/{tot}, tier={cs['tier_ok']}/{cs['cli_total']}, "
                f"vocab_unique={len(vocab_unique_pass)}/{len(vocab_unique_total)}"
            )
        else:
            note = f"gate={cs['gate_ok']}/{tot}, tier={cs['tier_ok']}/{cs['cli_total']}"
            if cs["extra_total"]:
                note += f", deep={cs['extra_ok']}/{cs['extra_total']}"
        categories_out[cat] = {
            "score_pct": sc_pct,
            "passed": pas,
            "total": tot,
            "notes": note,
        }

    elapsed_s = round(time.perf_counter() - t_start, 3)

    summary = {
        "non_cli_fpr_pct": non_cli_fpr_pct,
        "cli_recall_pct": cli_recall_pct,
        "gate_precision_pct": gate_precision_pct,
        "gate_f1_pct": gate_f1_pct,
        "threat_detection_pct": threat_detection_pct,
        "benign_specificity_pct": benign_specificity_pct,
        "obfuscation_recovery_pct": obfuscation_recovery_pct,
        "polyglot_ps_py_pct": polyglot_ps_py_pct,
        "vocabulary_coverage_pct": vocabulary_coverage_pct,
        "cert_judgment_pct": cert_judgment_pct,
        "atlas_commands": int(atlas_stats.get("commands", 0)),
        "atlas_flags": int(atlas_stats.get("flags", 0)),
        "atlas_capabilities": int(atlas_stats.get("capabilities", 0)),
        "overall_score_pct": overall_score_pct,
    }

    return {
        "cycle_id": cycle_id,
        "description": description or f"mode={mode}, tls_vm={run_tls_vm}",
        "mode": mode,
        "corpus_path": str(corpus_path),
        "corpus_sha256": corpus_doc.get("cases_sha256", ""),
        "cases_evaluated": len(cases),
        "vm_kernel": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "elapsed_s": elapsed_s,
        "counts": {
            "gate_tp": tp,
            "gate_fp": fp,
            "gate_tn": tn,
            "gate_fn": fn,
            "threat_pass": threat_pass,
            "threat_total": threat_total,
            "benign_pass": benign_pass,
            "benign_total": benign_total,
            "obf_pass": obf_pass,
            "obf_total": obf_total,
            "polyglot_pass": poly_pass,
            "polyglot_total": poly_total,
            "vocab_cmd_pass": vocab_cmd_pass,
            "vocab_cmd_total": vocab_cmd_total,
            "vocab_unique_pass": len(vocab_unique_pass),
            "vocab_unique_total": len(vocab_unique_total),
            "cert_offline_pass": cert_offline_pass,
            "cert_offline_total": cert_offline_total,
            "vm_pki_pass": vm_pki_pass,
            "vm_pki_total": vm_pki_total,
        },
        "summary": summary,
        "categories": categories_out,
        "failing_cases_capped_at": max_failures,
        "failing_cases": failing_cases,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="HearthShell Bash Inspector v3 deterministic benchmark runner.")
    parser.add_argument("--corpus", type=Path, default=DEFAULT_CORPUS, help="Path to master_corpus.json.")
    parser.add_argument("--mode", choices=("direct", "sandbox"), default="direct", help="Analyzer mode.")
    parser.add_argument("--offline-only", action="store_true", help="Skip live loopback PKI VM tests.")
    parser.add_argument("--run-tls-vm", action="store_true", help="Enable live loopback PKI VM tests.")
    parser.add_argument("--tls-pki-module", type=Path, default=DEFAULT_TLS_PKI, help="Path to tls_test_pki.py.")
    parser.add_argument("--categories", default="", help="Comma-separated subset of categories to run.")
    parser.add_argument("--max-failures", type=int, default=80, help="Cap diagnostic failing_cases entries.")
    parser.add_argument("--cycle-id", default="AD_HOC", help="Cycle identifier (e.g. C0_BASELINE).")
    parser.add_argument("--description", default="", help="Human-readable run description.")
    parser.add_argument("--hearthav-src", type=Path, default=None, help="Override HearthAV/src path.")
    parser.add_argument("--output", type=Path, default=None, help="Write full JSON report to this path.")
    parser.add_argument("--json", action="store_true", help="Print full JSON report to stdout.")
    parser.add_argument("--record-tracker", action="store_true", help="Record cycle via research_tracker.py.")
    args = parser.parse_args()

    cat_filter = {c.strip() for c in args.categories.split(",") if c.strip()} or None
    use_tls_vm = bool(args.run_tls_vm and not args.offline_only)

    report = run_benchmark(
        args.corpus,
        mode=args.mode,
        run_tls_vm=use_tls_vm,
        tls_pki_path=args.tls_pki_module,
        category_filter=cat_filter,
        max_failures=args.max_failures,
        cycle_id=args.cycle_id,
        description=args.description,
        hearthav_src=args.hearthav_src,
    )

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.record_tracker:
        sys.path.insert(0, str(RESEARCH_ROOT / "scripts"))
        import research_tracker  # type: ignore[import-not-found]
        research_tracker.record_benchmark_cycle(report)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        s = report["summary"]
        print(
            f"=== HearthShell Bash Inspector v3 Benchmark [{report['cycle_id']}] "
            f"(mode={report['mode']}, n={report['cases_evaluated']}, {report['elapsed_s']}s) ==="
        )
        print(f"  Overall Composite Score : {s['overall_score_pct']:6.2f}%")
        print(f"  Non-CLI FPR (lower=good): {s['non_cli_fpr_pct']:6.2f}%  | CLI Recall: {s['cli_recall_pct']:6.2f}%  | Gate F1: {s['gate_f1_pct']:6.2f}%")
        print(f"  Threat Detection        : {s['threat_detection_pct']:6.2f}%  | Benign Specificity: {s['benign_specificity_pct']:6.2f}%")
        print(f"  Obfuscation Recovery    : {s['obfuscation_recovery_pct']:6.2f}%  | Polyglot PS+Py    : {s['polyglot_ps_py_pct']:6.2f}%")
        print(f"  Vocabulary Coverage     : {s['vocabulary_coverage_pct']:6.2f}%  | TLS Cert Judgment : {s['cert_judgment_pct']:6.2f}%")
        print(
            f"  Atlas Inventory         : {s['atlas_commands']} cmds, "
            f"{s['atlas_flags']} flags, {s['atlas_capabilities']} caps"
        )
        print("  Per-Category Scorecard:")
        for cat, cinfo in report["categories"].items():
            print(f"    {cat:<32} {cinfo['score_pct']:6.2f}% ({cinfo['passed']:>3}/{cinfo['total']:<3})  {cinfo['notes']}")
        if args.output:
            print(f"  Report saved to: {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
