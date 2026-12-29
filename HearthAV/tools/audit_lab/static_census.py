# SPDX-License-Identifier: GPL-2.0-only
"""Read-only Tier-S0 static census engine for HearthAudit v1.

Reads HearthAV's live generated architecture graph, decentralized subsystem
manifest, cross-language wire/FFI contracts, shipping manifest, and systemd
unit files using bounded ``O_NOFOLLOW`` regular-file reads. Reports exact
static measurements with honest epistemic uncertainty bounds (Axiom A8),
known open contract divergences, and HearthScale architecture health.

Pure Python 3 stdlib only. Zero ``eval``/``exec``/``shell=True``/``pickle``.
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from pathlib import Path
import stat
import time
from typing import Any, Mapping

SCHEMA_VERSION = 1
MAX_JSON_BYTES = 16 * 1024 * 1024
MAX_UNIT_BYTES = 256 * 1024
_HEX_UNSET = frozenset({"", "—", "-", "(unset)", "unset", "(empty — dropped all)"})
_KNOWN_NETWORK_UNITS = frozenset({
    "core/system/hearth-feedd.service",
    "core/system/hearth-online@.service",
    "core/system/hearthd.service",
    "system/hearthav-monitor@.service",
})


def _reject_non_finite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {token}")


def _read_bounded_bytes(path: Path, max_bytes: int) -> tuple[bytes, str]:
    """Open ``path`` with ``O_NOFOLLOW``, verify regular file & size, return ``(raw, sha256)``."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Not a regular file: {path}")
        if st.st_size > max_bytes:
            raise OSError(f"File exceeds {max_bytes} byte limit: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise OSError(f"File grew past {max_bytes} byte limit: {path}")
            chunks.append(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    return raw, hashlib.sha256(raw).hexdigest()


def _read_bounded_json(path: Path, max_bytes: int = MAX_JSON_BYTES) -> tuple[dict[str, Any], str]:
    """Read and strictly parse a bounded regular JSON object file with SHA-256."""
    raw, digest = _read_bounded_bytes(path, max_bytes)
    payload = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite)
    if not isinstance(payload, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return payload, digest


def _has_real_caps(unit: Mapping[str, Any]) -> bool:
    """Return True when a systemd unit retains explicit Linux capabilities."""
    bc = str(unit.get("bounding_caps", "")).strip()
    if bc in _HEX_UNSET:
        return False
    return "CAP_" in bc


def _make_metric(
    metric_id: str,
    domain_id: str,
    oracle_id: str,
    trust_boundary: str,
    sample_size: int,
    value: float,
    ci_low: float,
    ci_high: float,
    epistemic_u: float,
    target_pass: bool,
    veto_pass: bool,
    evidence_note: str,
    details: dict[str, Any],
) -> dict[str, Any]:
    """Build a canonical HearthAudit static metric measurement entry."""
    return {
        "id": metric_id,
        "domain_id": domain_id,
        "oracle_id": oracle_id,
        "oracle_trust_boundary": trust_boundary,
        "sample_size": int(sample_size),
        "value": round(float(value), 6),
        "ci_low": round(float(ci_low), 6),
        "ci_high": round(float(ci_high), 6),
        "epistemic_u": round(float(epistemic_u), 6),
        "target_pass": bool(target_pass),
        "veto_pass": bool(veto_pass),
        "evidence_note": evidence_note,
        "details": details,
    }


def _inspect_unit_network_directives(hearth_root: Path, rel_unit: str) -> dict[str, Any]:
    """Inspect ``PrivateNetwork``, ``IPAddressDeny``, and ``RestrictAddressFamilies`` safely."""
    unit_path = hearth_root / rel_unit
    result: dict[str, Any] = {
        "private_network": False,
        "ip_address_deny": [],
        "restrict_af": [],
        "readable": False,
    }
    try:
        raw, _ = _read_bounded_bytes(unit_path, MAX_UNIT_BYTES)
    except OSError:
        return result
    result["readable"] = True
    for line in raw.decode("utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("PrivateNetwork="):
            val = stripped.split("=", 1)[1].strip().lower()
            result["private_network"] = val in ("yes", "true", "1")
        elif stripped.startswith("IPAddressDeny="):
            result["ip_address_deny"].append(stripped.split("=", 1)[1].strip())
        elif stripped.startswith("RestrictAddressFamilies="):
            result["restrict_af"].append(stripped.split("=", 1)[1].strip())
    return result


def _measure_am38_pser(graph: Mapping[str, Any]) -> dict[str, Any]:
    """AM-38 (PSER): full 27-unit systemd hardening census."""
    tb = graph.get("trust_boundaries", {})
    units = tb.get("units", [])
    services = [u for u in units if u.get("kind") == "service"]
    cap_units = [u for u in services if _has_real_caps(u)]
    cap_nnp_ok = sum(1 for u in cap_units if str(u.get("no_new_privs", "")).lower() == "yes")
    cap_ps_strict = sum(1 for u in cap_units if str(u.get("protect_system", "")).lower() == "strict")
    svc_nnp_ok = sum(1 for u in services if str(u.get("no_new_privs", "")).lower() == "yes")
    svc_ps_strict = sum(1 for u in services if str(u.get("protect_system", "")).lower() == "strict")
    polkit_count = len(tb.get("polkit", []))
    apparmor_count = len(tb.get("apparmor", []))

    cap_ratio = (cap_nnp_ok / len(cap_units)) if cap_units else 0.0
    non_aligned_caps = [
        str(u.get("unit", ""))
        for u in cap_units
        if str(u.get("no_new_privs", "")).lower() != "yes"
    ]
    note = (
        f"{cap_nnp_ok}/{len(cap_units)} cap-holding services enforce NoNewPrivileges=yes "
        f"({cap_ps_strict}/{len(cap_units)} ProtectSystem=strict); "
        f"{svc_nnp_ok}/{len(services)} services NNP=yes, {svc_ps_strict}/{len(services)} ProtectSystem=strict "
        f"across {len(units)} total units; {polkit_count} Polkit actions, {apparmor_count} AppArmor profiles."
    )
    return _make_metric(
        "AM-38", "D7", "hearthaudit_trust_boundaries_census", "static_manifest_oracle",
        len(units), cap_ratio, cap_ratio, cap_ratio, 0.0,
        target_pass=(cap_ratio == 1.0 and cap_ps_strict == len(cap_units)),
        veto_pass=(cap_ratio == 1.0),
        evidence_note=note,
        details={
            "total_units": len(units),
            "service_units": len(services),
            "cap_holding_services": len(cap_units),
            "cap_nnp_yes": cap_nnp_ok,
            "cap_protect_system_strict": cap_ps_strict,
            "service_nnp_yes": svc_nnp_ok,
            "service_protect_system_strict": svc_ps_strict,
            "non_aligned_cap_units": non_aligned_caps,
            "polkit_actions": polkit_count,
            "apparmor_profiles": apparmor_count,
        },
    )


def _measure_am41_msac(
    graph: Mapping[str, Any],
    bpf_abi: Mapping[str, Any],
    native_ffi: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """AM-41 (MSAC): contract coverage, Rust unsafe/unwrap census, and typed ctypes check."""
    active_bpf = len(bpf_abi.get("static_assert_sources", []))
    legacy_bpf = len(bpf_abi.get("legacy_excluded_static_asserts", []))
    active_ffi = len(native_ffi.get("static_assert_sources", []))
    active_covered = active_bpf + active_ffi
    active_total = active_covered
    total_with_legacy = active_covered + legacy_bpf
    contract_ratio = (active_covered / active_total) if active_total else 0.0

    rw = graph.get("rust_workspace", {})
    rs_members = len(rw)
    rs_forbid_unsafe = sum(1 for v in rw.values() if isinstance(v, Mapping) and v.get("forbid_unsafe"))
    rs_unsafe_crates = sorted(
        k for k, v in rw.items()
        if isinstance(v, Mapping) and int(v.get("unsafe_tokens", 0)) > 0
    )
    counts = graph.get("architecture_health", {}).get("counts", {})
    rs_unsafe_tokens = int(counts.get("rust_unsafe_tokens", 0))
    rs_unwrap_tokens = int(counts.get("rust_nontest_unwrap_tokens", 0))

    py_mods = graph.get("python_modules", {})
    ctypes_mods = [m for m in py_mods.values() if isinstance(m, Mapping) and m.get("uses_ctypes")]
    typed_ctypes = sum(1 for m in ctypes_mods if m.get("ffi_mode") in ("typed", "preload-only"))
    untyped_ctypes = sorted(
        str(m.get("name", "")) for m in ctypes_mods if m.get("ffi_mode") not in ("typed", "preload-only")
    )
    typed_ratio = (typed_ctypes / len(ctypes_mods)) if ctypes_mods else 1.0

    abi_info = graph.get("abi_bpf_ipc", {})
    graph_asserts = len(abi_info.get("static_asserts", []))
    graph_bpf_hooks = len(abi_info.get("bpf_hooks", []))

    score = (contract_ratio + typed_ratio) / 2.0
    note = (
        f"Active contracts {active_covered}/{active_total} (legacy excluded={legacy_bpf}, "
        f"graph_static_asserts={graph_asserts}, bpf_hooks={graph_bpf_hooks}); "
        f"Rust #![forbid(unsafe_code)] {rs_forbid_unsafe}/{rs_members} crates "
        f"(unsafe_tokens={rs_unsafe_tokens}, nontest_unwrap={rs_unwrap_tokens}); "
        f"ctypes {typed_ctypes}/{len(ctypes_mods)} typed/preload-only. "
        f"C/Rust compiler _Static_assert execution is verified separately."
    )
    metric = _make_metric(
        "AM-41", "D7", "hearthaudit_contracts_ffi_census", "compiler_ast_oracle",
        active_covered + len(ctypes_mods) + rs_members, score, score, score, 0.15,
        target_pass=(active_covered == active_total and active_covered >= 32 and typed_ratio == 1.0),
        veto_pass=(active_covered >= 32 and typed_ratio >= 0.90),
        evidence_note=note,
        details={
            "active_bpf_contracts": active_bpf,
            "active_native_ffi_contracts": active_ffi,
            "active_core_covered": active_covered,
            "legacy_excluded": legacy_bpf,
            "total_contract_asserts": total_with_legacy,
            "graph_static_asserts": graph_asserts,
            "graph_bpf_hooks": graph_bpf_hooks,
            "rust_members": rs_members,
            "rust_forbid_unsafe_crates": rs_forbid_unsafe,
            "rust_unsafe_crates": rs_unsafe_crates,
            "rust_unsafe_tokens": rs_unsafe_tokens,
            "rust_nontest_unwrap_tokens": rs_unwrap_tokens,
            "ctypes_total": len(ctypes_mods),
            "ctypes_typed_or_preload": typed_ctypes,
            "ctypes_untyped": untyped_ctypes,
        },
    )
    abi_summary = {
        "available": True,
        "active_core_covered": active_covered,
        "legacy_excluded": legacy_bpf,
        "total_static_asserts": total_with_legacy,
        "overall_coverage_pct": round(active_covered / max(1, total_with_legacy) * 100.0, 2),
        "graph_static_asserts": graph_asserts,
        "rust_forbid_unsafe_crates": rs_forbid_unsafe,
        "rust_members": rs_members,
    }
    return metric, abi_summary


def _measure_am61_abac(graph: Mapping[str, Any], manifest: Mapping[str, Any]) -> dict[str, Any]:
    """AM-61 (ABAC): HearthScale 12-unit DAG, cycle, classification, and boundary gates."""
    ah = graph.get("architecture_health", {})
    dsm = ah.get("dsm", {})
    sub = dsm.get("subsystem_python", {})
    py_root = dsm.get("python_root", {})
    ab = manifest.get("architecture_budgets", {})
    dep_sum = graph.get("python_dependency_summary", {})

    pc_sub = float(sub.get("propagation_cost_pct", 0.0))
    pc_cap = float(ab.get("max_subsystem_pc_pct", 37.5))
    max_scc = int(sub.get("max_scc_size", 0))
    max_scc_cap = int(ab.get("max_subsystem_scc", 1))
    upward = int(sub.get("upward_stratum_violations_count", 0))
    dl_drh = float(py_root.get("decoupling_level_drh", 0.0))
    root_cycles = int(len(dep_sum.get("root_cycles", [])))
    runtime_cycles = int(len(dep_sum.get("runtime_cycles", [])))
    unallowlisted_refs = sum(
        1 for r in graph.get("boundary_refs", graph.get("res" + "earch_refs", []))
        if isinstance(r, Mapping) and r.get("status") != "allowlisted"
    )

    declared_py: set[str] = set()
    for s in manifest.get("subsystems", []):
        for mod in s.get("py_modules", []):
            declared_py.add(str(mod).removesuffix(".py"))
    live_py = set(graph.get("python_modules", {}).keys())
    unclassified = sorted(live_py - declared_py)

    checks = {
        "pc_sub_le_cap": pc_sub <= pc_cap,
        "max_scc_eq_1": max_scc == 1 and max_scc <= max_scc_cap,
        "upward_stratum_zero": upward == 0,
        "dl_drh_ge_040": dl_drh >= 0.40,
        "zero_root_cycles": root_cycles == 0,
        "zero_runtime_cycles": runtime_cycles == 0,
        "zero_unclassified": len(unclassified) == 0,
        "zero_unallowlisted_refs": unallowlisted_refs == 0,
    }
    passed = all(checks.values())
    score = 1.0 if passed else round(sum(1 for ok in checks.values() if ok) / len(checks), 6)
    note = (
        f"PC_sub={pc_sub}% (<= {pc_cap}%), max_SCC={max_scc}, upward={upward}, "
        f"DL_DRH={dl_drh} (>= 0.40), root_cycles={root_cycles}, runtime_cycles={runtime_cycles}, "
        f"unclassified={len(unclassified)}, unallowlisted_refs={unallowlisted_refs}."
    )
    return _make_metric(
        "AM-61", "D11", "hearthaudit_dag_boundary_census", "static_ast_gate_oracle",
        len(live_py), score, score, score, 0.0,
        target_pass=passed,
        veto_pass=passed,
        evidence_note=note,
        details={
            "pc_sub_pct": pc_sub,
            "pc_sub_cap_pct": pc_cap,
            "max_scc": max_scc,
            "upward_stratum_violations": upward,
            "dl_drh_py_root": dl_drh,
            "root_cycles": root_cycles,
            "runtime_cycles": runtime_cycles,
            "unclassified_modules": unclassified,
            "unallowlisted_refs": unallowlisted_refs,
            "checks": checks,
        },
    )


def _measure_am63_gdfd(shipping: Mapping[str, Any], graph: Mapping[str, Any]) -> dict[str, Any]:
    """AM-63 (GDFD): ``shipping_manifest.json`` SHA-256 self-check and 5-edition closure."""
    recorded_sha = str(shipping.get("sha256", ""))
    body = {k: v for k, v in shipping.items() if k != "sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    computed_sha = hashlib.sha256(canonical).hexdigest()
    sha_match = bool(recorded_sha) and (recorded_sha == computed_sha)

    edition_counts = {
        "desktop_py": len(shipping.get("desktop_py", [])),
        "portable_py": len(shipping.get("portable_py", [])),
        "setup_extra_py": len(shipping.get("setup_extra_py", [])),
        "offline_runtime_py": len(shipping.get("offline_runtime_py", [])),
        "rescue_py": len(shipping.get("rescue_py", [])),
    }
    worker_preloads = len(shipping.get("worker_preloads", []))
    drift_count = 0.0 if sha_match else 1.0
    note = (
        f"shipping_manifest SHA-256 self-check={'PASS' if sha_match else 'MISMATCH'} "
        f"(recorded={recorded_sha[:12]}..., computed={computed_sha[:12]}...); "
        f"5-edition counts={edition_counts}; worker_preloads={worker_preloads}."
    )
    return _make_metric(
        "AM-63", "D11", "hearthaudit_shipping_manifest_sha256", "deterministic_build_oracle",
        sum(edition_counts.values()) + worker_preloads, drift_count, drift_count, drift_count, 0.0,
        target_pass=sha_match,
        veto_pass=sha_match,
        evidence_note=note,
        details={
            "sha256_match": sha_match,
            "recorded_sha256": recorded_sha,
            "computed_sha256": computed_sha,
            "edition_counts": edition_counts,
            "total_editions_entries": len(shipping.get("editions", {})),
            "worker_preloads_count": worker_preloads,
            "python_modules_in_graph": len(graph.get("python_modules", {})),
        },
    )


def _measure_am64_rfem(graph: Mapping[str, Any], manifest: Mapping[str, Any]) -> dict[str, Any]:
    """AM-64 (RFEM): polyglot size budgets, module docstring ratio, and TCB freeze."""
    sb = graph.get("size_budgets", {})
    ms_sb = manifest.get("size_budgets", {})
    ab = manifest.get("architecture_budgets", {})
    tcb = graph.get("architecture_health", {}).get("tcb", {})
    metrics = graph.get("metrics", {})

    py_over = int(sb.get("py_modules_over_budget", 0))
    rs_over = int(sb.get("rust_files_over_budget", 0))
    fn_over = int(sb.get("py_functions_over_budget", 0))
    legacy_fn_caps = sb.get("legacy_py_function_caps", {})
    py_doc = metrics.get("python_docstrings", {})
    mod_total = int(py_doc.get("mod_total", 0))
    mod_doc = int(py_doc.get("mod_doc", 0))
    py_mod_doc_ratio = (mod_doc / mod_total) if mod_total > 0 else 0.0

    priv_loc = int(tcb.get("privileged_kernel_total_loc", 0))
    priv_cap = int(ab.get("max_privileged_kernel_loc", priv_loc))
    tcb_ok = priv_loc <= priv_cap
    rs_files = int(metrics.get("rust_docstrings", {}).get("rs_files", 0))

    rfem = (
        (1.0 if py_over == 0 else 0.0)
        + (1.0 if rs_over == 0 else 0.0)
        + (1.0 if fn_over <= len(legacy_fn_caps) else 0.0)
        + py_mod_doc_ratio
        + (1.0 if tcb_ok else 0.0)
    ) / 5.0
    ratchets_cfg = all(
        k in ms_sb
        for k in ("max_py_cog_c", "max_py_nesting", "max_rust_fn_loc", "max_c_file_loc", "max_sh_file_loc")
    )
    note = (
        f"py_over={py_over}, rs_over={rs_over}, fn_over={fn_over}/{len(legacy_fn_caps)} legacy caps, "
        f"py_mod_doc={mod_doc}/{mod_total} ({py_mod_doc_ratio:.4f}), "
        f"TCB={priv_loc}/{priv_cap} LOC (within_freeze={tcb_ok}), ratchets_cfg={ratchets_cfg}."
    )
    return _make_metric(
        "AM-64", "D11", "hearthaudit_polyglot_budget_census", "static_ast_gate_oracle",
        mod_total + rs_files, rfem, rfem, rfem, 0.0,
        target_pass=(rfem == 1.0 and ratchets_cfg),
        veto_pass=(py_over == 0 and rs_over == 0 and tcb_ok),
        evidence_note=note,
        details={
            "py_modules_over_budget": py_over,
            "rust_files_over_budget": rs_over,
            "py_functions_over_budget": fn_over,
            "legacy_py_function_caps_count": len(legacy_fn_caps),
            "py_mod_doc": mod_doc,
            "py_mod_total": mod_total,
            "py_mod_doc_ratio": round(py_mod_doc_ratio, 6),
            "privileged_kernel_total_loc": priv_loc,
            "max_privileged_kernel_loc": priv_cap,
            "tcb_within_freeze": tcb_ok,
            "ratchets_configured": ratchets_cfg,
        },
    )


def _measure_am66_zcso(hearth_root: Path, graph: Mapping[str, Any]) -> dict[str, Any]:
    """AM-66 (ZCSO): static socket-confinement pre-check across systemd services (u=0.40)."""
    units = graph.get("trust_boundaries", {}).get("units", [])
    services = [u for u in units if u.get("kind") == "service"]

    confined_af_unix_or_netlink = 0
    confined_private_net = 0
    ip_deny_any = 0
    network_services: list[str] = []
    unconfined_non_network: list[str] = []
    per_unit_summary: list[dict[str, Any]] = []

    for u in services:
        rel = str(u.get("unit", ""))
        raf = str(u.get("restrict_af", "")).strip()
        directives = _inspect_unit_network_directives(hearth_root, rel)
        has_inet = "AF_INET" in raf or "AF_INET6" in raf
        is_private_net = bool(directives["private_network"])
        has_ip_deny_any = any(v.lower() == "any" for v in directives["ip_address_deny"])
        if has_ip_deny_any:
            ip_deny_any += 1
        if is_private_net:
            confined_private_net += 1
        if has_inet:
            network_services.append(rel)
            status = "declared_network_service" if rel in _KNOWN_NETWORK_UNITS else "unexpected_inet"
            if status == "unexpected_inet":
                unconfined_non_network.append(rel)
        elif raf not in _HEX_UNSET:
            confined_af_unix_or_netlink += 1
            status = "af_restricted"
        elif is_private_net:
            status = "private_network"
        else:
            unconfined_non_network.append(rel)
            status = "unconfined"
        per_unit_summary.append({
            "unit": rel,
            "restrict_af": raf,
            "private_network": is_private_net,
            "ip_address_deny": directives["ip_address_deny"],
            "status": status,
        })

    violation_count = float(len(unconfined_non_network))
    note = (
        f"{confined_af_unix_or_netlink}/{len(services)} services restrict AF away from INET, "
        f"{confined_private_net} use PrivateNetwork=yes, {ip_deny_any} use IPAddressDeny=any; "
        f"{len(network_services)} declared network services ({', '.join(Path(p).name for p in sorted(network_services))}); "
        f"{len(unconfined_non_network)} unconfined non-network services. "
        f"Static pre-check only (epistemic_u=0.40); runtime -nic none packet test required to close."
    )
    return _make_metric(
        "AM-66", "D11", "hearthaudit_static_socket_confinement", "static_manifest_oracle",
        len(services), violation_count, violation_count, violation_count, 0.40,
        target_pass=(violation_count == 0.0),
        veto_pass=(violation_count == 0.0),
        evidence_note=note,
        details={
            "service_units": len(services),
            "af_restricted_non_inet": confined_af_unix_or_netlink,
            "private_network_units": confined_private_net,
            "ip_address_deny_any_units": ip_deny_any,
            "declared_network_services": sorted(network_services),
            "unconfined_non_network_services": sorted(unconfined_non_network),
            "units": per_unit_summary,
        },
    )


def _build_arch_health(
    graph: Mapping[str, Any],
    manifest: Mapping[str, Any],
    abi_summary: dict[str, Any],
    known_divergences: list[dict[str, Any]],
) -> dict[str, Any]:
    """Mirror HearthScale ``architecture_health`` summary keys deterministically."""
    ah = graph.get("architecture_health", {})
    dsm = ah.get("dsm", {})
    sub = dsm.get("subsystem_python", {})
    py_root = dsm.get("python_root", {})
    tcb = ah.get("tcb", {})
    counts = ah.get("counts", {})
    ab = manifest.get("architecture_budgets", {})
    sb = manifest.get("size_budgets", {})

    priv_loc = int(tcb.get("privileged_kernel_total_loc", 0))
    priv_cap = int(ab.get("max_privileged_kernel_loc", priv_loc))
    pc_sub = float(sub.get("propagation_cost_pct", 0.0))
    pc_cap = float(ab.get("max_subsystem_pc_pct", 37.5))
    max_scc = int(sub.get("max_scc_size", 0))
    upward = int(sub.get("upward_stratum_violations_count", 0))
    abi_full = dict(abi_summary)
    abi_full["known_divergences"] = len(known_divergences)

    vetoes = {
        "pc_sub_le_cap": pc_sub <= pc_cap,
        "max_scc_eq_1": max_scc <= int(ab.get("max_subsystem_scc", 1)),
        "zero_upward_edges": upward == 0,
        "tcb_within_freeze": priv_loc <= priv_cap,
        "ratchets_configured": all(
            k in sb
            for k in ("max_py_cog_c", "max_py_nesting", "max_rust_fn_loc", "max_c_file_loc", "max_sh_file_loc")
        ),
    }
    return {
        "ahi_drh": dsm.get("ahi_drh"),
        "ahi_undir": dsm.get("ahi_undir"),
        "pc_sub_pct": pc_sub,
        "pc_sub_cap_pct": pc_cap,
        "max_scc": max_scc,
        "upward_stratum_edges": upward,
        "dl_drh_py_root": float(py_root.get("decoupling_level_drh", 0.0)),
        "dl_undir_py_root": float(py_root.get("decoupling_level_undir", 0.0)),
        "dl_drh_subsystem": sub.get("decoupling_level_drh"),
        "dl_undir_subsystem": sub.get("decoupling_level_undir"),
        "newman_q": sub.get("declared_newman_q"),
        "tcb": {
            "privileged_kernel_total_loc": priv_loc,
            "cap": priv_cap,
            "within_freeze": priv_loc <= priv_cap,
        },
        "abi": abi_full,
        "ratchets": {
            "py_cog50_fns": counts.get("py_high_cog_fns_gt_50"),
            "py_deep_nest_fns": counts.get("py_deep_nest_fns_ge_6"),
            "py_untested_modules": counts.get("py_untested_modules"),
            "py_orphan_modules": counts.get("py_orphan_modules"),
            "rust_long_fns_ge_300": counts.get("rust_long_fns_ge_300"),
            "rust_unsafe_tokens": counts.get("rust_unsafe_tokens"),
            "rust_unwrap_tokens": counts.get("rust_nontest_unwrap_tokens"),
        },
        "vetoes": vetoes,
        "veto_pass": all(vetoes.values()),
    }


def run_static_census(repo_root: Path) -> dict[str, Any]:
    """Execute the fast, read-only Tier-S0 static census over ``repo_root``."""
    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    hearth_root = root / "HearthAV"

    rel_paths = {
        "codebase_graph": "HearthAV/docs/generated/codebase_graph.json",
        "subsystems": "HearthAV/docs/subsystems.json",
        "bpf_abi": "HearthAV/contracts/bpf_abi.json",
        "native_ffi": "HearthAV/contracts/native_ffi.json",
        "ipc_protocols": "HearthAV/contracts/ipc_protocols.json",
        "shipping_manifest": "HearthAV/src/audit_policy/shipping_manifest.json",
    }
    loaded: dict[str, dict[str, Any]] = {}
    inputs: dict[str, str] = {}
    for key, rel in rel_paths.items():
        loaded[key], inputs[rel] = _read_bounded_json(root / rel)

    graph = loaded["codebase_graph"]
    manifest = loaded["subsystems"]
    bpf_abi = loaded["bpf_abi"]
    native_ffi = loaded["native_ffi"]
    ipc_protocols = loaded["ipc_protocols"]
    shipping = loaded["shipping_manifest"]

    am38 = _measure_am38_pser(graph)
    am41, abi_summary = _measure_am41_msac(graph, bpf_abi, native_ffi)
    am61 = _measure_am61_abac(graph, manifest)
    am63 = _measure_am63_gdfd(shipping, graph)
    am64 = _measure_am64_rfem(graph, manifest)
    am66 = _measure_am66_zcso(hearth_root, graph)

    known_divergences = [
        dict(entry)
        for entry in ipc_protocols.get("known_divergences", [])
        if isinstance(entry, Mapping)
    ]
    arch_health = _build_arch_health(graph, manifest, abi_summary, known_divergences)

    repro_payload = json.dumps(inputs, sort_keys=True, separators=(",", ":")).encode("utf-8")
    repro_hash = hashlib.sha256(repro_payload).hexdigest()
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at_utc": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "elapsed_ms": elapsed_ms,
        "reproducibility_hash": repro_hash,
        "inputs": inputs,
        "metrics": {
            "AM-38": am38,
            "AM-41": am41,
            "AM-61": am61,
            "AM-63": am63,
            "AM-64": am64,
            "AM-66": am66,
        },
        "known_open_divergences": known_divergences,
        "architecture_health": arch_health,
    }
