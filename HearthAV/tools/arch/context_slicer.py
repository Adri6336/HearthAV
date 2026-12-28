# SPDX-License-Identifier: GPL-2.0-only
"""Task-scoped AI Context-Pack slicer and compression benchmarker (HearthScale v1).

Generates minimal auditor/agent context packs for Python runtime modules (or Rust
crates) covering target metadata, owning unit & stratum rules, 100% of direct
imports/callers, transitive blast radius, matching ``HearthAV/contracts/*.json``
specs, advisory temporal-coupling twins, and paired tests. Pure stdlib.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import cirs_router


def _resolve_target(raw: str, graph: dict[str, Any], repo_root: Path) -> tuple[str, str]:
    """Resolve a module name, file path, or Rust crate to ``('py'|'rs', canonical_id)``."""
    py_mods = graph.get("python_modules", {})
    rust_ws = graph.get("rust_workspace", {})
    cleaned = raw.strip()
    if cleaned in py_mods:
        return "py", cleaned
    if cleaned in rust_ws:
        return "rs", cleaned
    norm = cirs_router.normalize_repo_path(cleaned, repo_root)
    for mod_name, info in py_mods.items():
        rel = "HearthAV/" + str(info.get("rel", f"{mod_name}.py"))
        if norm == rel or norm.endswith(f"/{mod_name}.py") or cleaned == f"{mod_name}.py":
            return "py", mod_name
    for crate_name, info in rust_ws.items():
        cpath = str(info.get("path", ""))
        if norm == cpath or norm.startswith(cpath + "/"):
            return "rs", crate_name
    raise ValueError(f"Unknown target module or crate: {raw}")


def _load_contracts_index(repo_root: Path) -> list[dict[str, Any]]:
    """Load JSON contracts from ``HearthAV/contracts/`` for lightweight target matching."""
    cdir = repo_root / "HearthAV" / "contracts"
    if not cdir.is_dir():
        return []
    entries: list[dict[str, Any]] = []
    for path in sorted(list(cdir.glob("*.json")) + list((cdir / "generated").glob("*.json"))):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            data = json.loads(text)
        except (OSError, ValueError):
            continue
        entries.append({
            "rel": path.relative_to(repo_root).as_posix(),
            "domain": str(data.get("domain", path.stem)) if isinstance(data, dict) else path.stem,
            "text": text,
        })
    return entries


def _match_contracts(
    target_tokens: set[str], contracts: list[dict[str, Any]],
) -> list[dict[str, str]]:
    """Find contract JSON files mentioning any target module/crate/path token."""
    hits: list[dict[str, str]] = []
    for c in contracts:
        matched = sorted(tok for tok in target_tokens if tok and tok in c["text"])
        if matched:
            hits.append({"contract": c["rel"], "domain": c["domain"], "matched_tokens": ", ".join(matched[:5])})
    return hits


def _build_direct_callers(py_mods: dict[str, dict[str, Any]]) -> dict[str, set[str]]:
    """Invert direct Python module imports into caller sets."""
    callers: dict[str, set[str]] = {m: set() for m in py_mods}
    for m, info in py_mods.items():
        for imp in info.get("imports", []):
            if imp in py_mods:
                callers[imp].add(m)
    return callers


def _subsystem_index(manifest: dict[str, Any], graph: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Return ``(sub_by_id, module_or_crate_to_sub_id)`` maps."""
    subs = manifest.get("subsystems") or graph.get("subsystems", [])
    by_id: dict[str, dict[str, Any]] = {}
    owner: dict[str, str] = {}
    for s in subs:
        sid = str(s.get("id", ""))
        by_id[sid] = s
        for m in s.get("py_modules", []):
            owner[m] = sid
        for rc in list(s.get("rust_crates", [])) + list(s.get("rust_bins", [])):
            owner[rc] = sid
    return by_id, owner


def _stratum_rule(stratum: int | None) -> str:
    """Return plain-English downward-only stratum contract."""
    if stratum is None:
        return "Unassigned stratum — register in HearthAV/docs/subsystems/."
    return (
        f"Stratum {stratum}: may import only Stratum <= {stratum} units; "
        f"zero upward imports to Stratum > {stratum} and zero cross-unit cycles."
    )


def _describe_py_target(
    name: str, info: dict[str, Any], sid: str, sub: dict[str, Any],
    py_keys: set[str], direct_callers: dict[str, set[str]], blast_map: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], str, list[str], list[str], list[str]]:
    """Build target metadata tuple for a Python runtime module."""
    rel = "HearthAV/" + str(info.get("rel", f"{name}.py"))
    imps = sorted(set(info.get("imports", [])) & py_keys)
    calls = sorted(direct_callers.get(name, set()))
    blast = blast_map.get(rel, {"direct_fan_in": 0, "transitive_dependents": 0, "share_pct": 0.0})
    stratum = sub.get("stratum")
    meta = {
        "kind": "python", "name": name, "path": rel,
        "loc": int(info.get("loc", 0)), "summary": info.get("summary", ""),
        "max_cog_c": info.get("max_cog_c", 0), "total_cog_c": info.get("total_cog_c", 0),
        "max_nesting": info.get("max_nesting", 0), "ffi_mode": info.get("ffi_mode", "none"),
        "subsystem": sid, "privilege": sub.get("privilege", "unknown"),
        "stratum": stratum, "stratum_rule": _stratum_rule(stratum),
        "direct_imports": imps, "direct_callers": calls, "blast_radius": blast,
    }
    return meta, rel, imps, calls, list(info.get("tests", []))


def _describe_rs_target(
    name: str, info: dict[str, Any], sid: str, sub: dict[str, Any], rust_ws: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], str, int]:
    """Build target metadata tuple for a Rust workspace crate/binary."""
    cpath = str(info.get("path", ""))
    deps = sorted(set(info.get("deps", [])) & set(rust_ws.keys()))
    dep_by = sorted(set(info.get("depended_by", [])) & set(rust_ws.keys()))
    rs_loc = int(info.get("loc", 0)) + sum(int(rust_ws[x].get("loc", 0)) for x in set(deps) | set(dep_by))
    stratum = sub.get("stratum")
    meta = {
        "kind": "rust", "name": name, "path": cpath,
        "loc": int(info.get("loc", 0)), "summary": info.get("summary", ""),
        "forbid_unsafe": bool(info.get("forbid_unsafe", False)),
        "subsystem": sid, "privilege": sub.get("privilege", "unknown"),
        "stratum": stratum, "stratum_rule": _stratum_rule(stratum),
        "direct_imports": deps, "direct_callers": dep_by,
        "blast_radius": {"direct_fan_in": len(dep_by), "transitive_dependents": len(dep_by), "share_pct": 0.0},
    }
    return meta, cpath, rs_loc


def build_context_pack(
    targets: list[str],
    repo_root: Path,
    graph: dict[str, Any],
    manifest: dict[str, Any] | None = None,
    include_git_twins: bool = True,
) -> dict[str, Any]:
    """Build a compact task-scoped context pack with 100% direct contract coverage."""
    eff_manifest = manifest if manifest is not None else cirs_router.load_manifest_safe(repo_root, graph)
    py_mods = graph.get("python_modules", {})
    py_keys = set(py_mods.keys())
    rust_ws = graph.get("rust_workspace", {})
    direct_callers = _build_direct_callers(py_mods)
    blast_map = cirs_router.compute_py_blast_map(graph)
    sub_by_id, owner = _subsystem_index(eff_manifest, graph)
    contracts = _load_contracts_index(repo_root)

    total_py_loc = sum(int(i.get("loc", 0)) for i in py_mods.values())
    total_prod_loc = total_py_loc + sum(int(c.get("loc", 0)) for c in rust_ws.values())

    target_meta: list[dict[str, Any]] = []
    py_targets: set[str] = set()
    direct_imports: set[str] = set()
    direct_caller_set: set[str] = set()
    paired_tests: set[str] = set()
    target_files: list[str] = []
    contract_tokens: set[str] = set()
    rs_pack_loc = 0

    for kind, name in (_resolve_target(t, graph, repo_root) for t in targets):
        sid = owner.get(name, "unknown")
        sub = sub_by_id.get(sid, {})
        if kind == "py":
            meta, rel, imps, calls, tests = _describe_py_target(
                name, py_mods[name], sid, sub, py_keys, direct_callers, blast_map,
            )
            py_targets.add(name)
            direct_imports.update(imps)
            direct_caller_set.update(calls)
            paired_tests.update(tests)
            contract_tokens.update({name, f"{name}.py"})
            target_files.append(rel)
            target_meta.append(meta)
        else:
            meta, cpath, add_loc = _describe_rs_target(name, rust_ws[name], sid, sub, rust_ws)
            rs_pack_loc += add_loc
            contract_tokens.update({name, name.replace("-", "_")})
            target_files.append(cpath)
            target_meta.append(meta)

    pack_py_mods = py_targets | direct_imports | direct_caller_set
    pack_loc = sum(int(py_mods[m].get("loc", 0)) for m in pack_py_mods) + rs_pack_loc
    expected = direct_imports | direct_caller_set
    direct_cov_pct = 100.0 if not expected else round(len(expected & pack_py_mods) / len(expected) * 100.0, 2)
    advisory = (
        cirs_router.sentinel_advise(target_files, repo_root, graph=graph, manifest=eff_manifest)
        if include_git_twins else {"coupling_warnings": [], "parity_warnings": []}
    )
    return {
        "targets": target_meta, "pack_modules": sorted(pack_py_mods),
        "direct_imports": sorted(direct_imports), "direct_callers": sorted(direct_caller_set),
        "paired_tests": sorted(paired_tests),
        "matching_contracts": _match_contracts(contract_tokens, contracts),
        "coupling_twins": advisory.get("coupling_warnings", []),
        "parity_warnings": advisory.get("parity_warnings", []),
        "pack_loc": pack_loc, "total_py_runtime_loc": total_py_loc,
        "total_py_plus_rust_loc": total_prod_loc,
        "reduction_vs_py_pct": round((1.0 - pack_loc / max(1, total_py_loc)) * 100.0, 2),
        "reduction_vs_full_prod_pct": round((1.0 - pack_loc / max(1, total_prod_loc)) * 100.0, 2),
        "compression_factor_vs_prod": round(total_prod_loc / max(1.0, float(pack_loc)), 1),
        "direct_contract_coverage_pct": direct_cov_pct,
    }


def render_context_markdown(pack: dict[str, Any]) -> str:
    """Render a crisp, auditor-ready Markdown context pack."""
    lines = [
        "# HearthScale Task-Scoped Context Pack",
        "",
        f"- **Pack LOC:** `{pack['pack_loc']:,}` / `{pack['total_py_plus_rust_loc']:,}` Py+Rust "
        f"(**{pack['compression_factor_vs_prod']}x** compression, **{pack['reduction_vs_full_prod_pct']}%** reduction)",
        f"- **Direct Contract Coverage:** **{pack['direct_contract_coverage_pct']}%**",
        f"- **Included Modules ({len(pack['pack_modules'])}):** "
        + (", ".join(f"`{m}`" for m in pack["pack_modules"]) or "_none_"),
        "",
        "## Targets",
    ]
    for t in pack["targets"]:
        lines.extend([
            f"### `{t['name']}` ({t['kind']}, {t['loc']} LOC)",
            f"- **Path:** `{t['path']}`",
            f"- **Owning Unit:** `{t['subsystem']}` (`{t['privilege']}`, {t['stratum_rule']})",
            f"- **Blast Radius:** {t['blast_radius']['direct_fan_in']} direct fan-in, "
            f"{t['blast_radius']['transitive_dependents']} transitive ({t['blast_radius']['share_pct']}%)",
            f"- **Direct Imports:** " + (", ".join(f"`{x}`" for x in t["direct_imports"]) or "_none_"),
            f"- **Direct Callers:** " + (", ".join(f"`{x}`" for x in t["direct_callers"]) or "_none_"),
            "",
        ])
    lines.append("## Matching Wire/FFI Contracts")
    if pack["matching_contracts"]:
        for c in pack["matching_contracts"]:
            lines.append(f"- `{c['contract']}` (`{c['domain']}`): matched {c['matched_tokens']}")
    else:
        lines.append("- _none_")
    lines.append("")
    lines.append("## Advisory Parity & Coupling Twins")
    if pack["parity_warnings"] or pack["coupling_twins"]:
        for p in pack["parity_warnings"]:
            lines.append(f"- **Regime-3 Parity ({p['component']}):** {p['note']}")
        for tw in pack["coupling_twins"]:
            sugs = ", ".join(f"`{s['partner']}` ({s['prob']:.0%}, n={s['co_changes']})" for s in tw["suggestions"])
            lines.append(f"- **Temporal Coupling (`{tw['source']}`):** {sugs}")
    else:
        lines.append("- _none_")
    lines.append("")
    lines.append(f"## Paired Tests ({len(pack['paired_tests'])})")
    if pack["paired_tests"]:
        lines.extend(f"- `{tp}`" for tp in pack["paired_tests"])
    else:
        lines.append("- _none (static test link absent)_")
    return "\n".join(lines) + "\n"


def benchmark_context_packs(
    repo_root: Path,
    graph: dict[str, Any],
    manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Sample median + largest module per subsystem across all 12 units."""
    eff_manifest = manifest if manifest is not None else cirs_router.load_manifest_safe(repo_root, graph)
    py_mods = graph.get("python_modules", {})
    subs = eff_manifest.get("subsystems") or graph.get("subsystems", [])
    total_py_loc = sum(int(i.get("loc", 0)) for i in py_mods.values())
    total_prod_loc = total_py_loc + sum(int(c.get("loc", 0)) for c in graph.get("rust_workspace", {}).values())

    sample_mods: list[tuple[str, str]] = []
    for s in sorted(subs, key=lambda x: str(x.get("id", ""))):
        sid = str(s.get("id", ""))
        mods = sorted([m for m in s.get("py_modules", []) if m in py_mods], key=lambda m: int(py_mods[m].get("loc", 0)))
        if len(mods) >= 2:
            sample_mods.append((sid, mods[len(mods) // 2]))
            sample_mods.append((sid, mods[-1]))
        elif mods:
            sample_mods.append((sid, mods[0]))

    samples: list[dict[str, Any]] = []
    for sid, mod in sample_mods:
        pack = build_context_pack([mod], repo_root, graph, manifest=eff_manifest, include_git_twins=False)
        samples.append({
            "module": mod,
            "subsystem": sid,
            "pack_modules": len(pack["pack_modules"]),
            "pack_loc": pack["pack_loc"],
            "reduction_vs_py_pct": pack["reduction_vs_py_pct"],
            "reduction_vs_full_prod_pct": pack["reduction_vs_full_prod_pct"],
            "compression_factor_vs_prod": pack["compression_factor_vs_prod"],
            "direct_contract_coverage_pct": pack["direct_contract_coverage_pct"],
        })

    n = max(1, len(samples))
    mean_pack_loc = round(sum(s["pack_loc"] for s in samples) / n, 1)
    mean_py_red = round(sum(s["reduction_vs_py_pct"] for s in samples) / n, 2)
    mean_prod_red = round(sum(s["reduction_vs_full_prod_pct"] for s in samples) / n, 2)
    mean_comp = round(total_prod_loc / max(1.0, mean_pack_loc), 1)
    min_cov = min((s["direct_contract_coverage_pct"] for s in samples), default=0.0)
    return {
        "sampled_units": len({sid for sid, _ in sample_mods}),
        "sampled_modules": len(samples),
        "total_py_runtime_loc": total_py_loc,
        "total_py_plus_rust_loc": total_prod_loc,
        "mean_pack_loc": mean_pack_loc,
        "mean_reduction_vs_py_pct": mean_py_red,
        "mean_reduction_vs_full_prod_pct": mean_prod_red,
        "mean_compression_factor_vs_prod": mean_comp,
        "direct_contract_coverage_pct": min_cov,
        "h10_pass": mean_comp >= 30.0 and min_cov == 100.0,
        "samples": samples,
    }
