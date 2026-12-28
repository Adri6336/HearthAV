# SPDX-License-Identifier: GPL-2.0-only
"""Dependency Structure Matrix (DSM) and graph-health metrics.

Computes Propagation Cost (PC), iterative Tarjan SCCs, Newman modularity Q,
transitive blast radius, hidden blast bombs, upward-stratum violations, the
unmodified ``exp1`` undirected Decoupling Level (``DL_undir``) for historical
continuity, and the direction-aware Design Rule Hierarchy Decoupling Level
(``DL_DRH``, Mo et al. ICSE 2016 / Wong et al. 2009). Pure stdlib, zero I/O.
"""
from __future__ import annotations

import collections
import math
from typing import Any

DEFAULT_STRATA: dict[str, int] = {
    "audit_policy_integrity": 0,
    "integrity_substrate": 0,
    "ui_primitives": 0,
    "scanning_engines": 1,
    "unified_core_bpf": 1,
    "legacy_kernel_confinement": 1,
    "bash_inspector": 2,
    "hearth_immune": 2,
    "monitoring_response": 2,
    "offline_boot_rescue": 2,
    "audit_policy_orch": 2,
    "desktop_ux": 3,
    "build_release_qa": 3,
}


def transitive_closure(adj: dict[str, set[str]]) -> dict[str, set[str]]:
    """Compute iterative forward reachability (including self) for every node."""
    reach: dict[str, set[str]] = {}
    for u in adj:
        vis = {u}
        stk = [u]
        while stk:
            cur = stk.pop()
            for v in adj.get(cur, ()):
                if v in adj and v not in vis:
                    vis.add(v)
                    stk.append(v)
        reach[u] = vis
    return reach


def reverse_graph(adj: dict[str, set[str]]) -> dict[str, set[str]]:
    """Invert directed adjacency map while retaining all declared nodes."""
    rev: dict[str, set[str]] = {u: set() for u in adj}
    for u, vs in adj.items():
        for v in vs:
            if v in rev:
                rev[v].add(u)
    return rev


def propagation_cost(adj: dict[str, set[str]]) -> tuple[float, dict[str, set[str]]]:
    """Compute MacCormack et al. Propagation Cost over the node reachability matrix."""
    n = len(adj)
    reach = transitive_closure(adj)
    if n == 0:
        return 0.0, reach
    return sum(len(v) for v in reach.values()) / (n * n), reach


def tarjan_sccs(adj: dict[str, set[str]]) -> list[list[str]]:
    """Compute strongly connected components iteratively (safe on deep graphs)."""
    index_counter = 0
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    result: list[list[str]] = []

    for root in sorted(adj):
        if root in indices:
            continue
        call_stack: list[tuple[str, list[str], int]] = [(root, sorted(w for w in adj.get(root, ()) if w in adj), 0)]
        indices[root] = lowlinks[root] = index_counter
        index_counter += 1
        stack.append(root)
        on_stack.add(root)
        while call_stack:
            v, neighbors, pos = call_stack[-1]
            if pos < len(neighbors):
                call_stack[-1] = (v, neighbors, pos + 1)
                w = neighbors[pos]
                if w not in indices:
                    indices[w] = lowlinks[w] = index_counter
                    index_counter += 1
                    stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, sorted(x for x in adj.get(w, ()) if x in adj), 0))
                elif w in on_stack:
                    if indices[w] < lowlinks[v]:
                        lowlinks[v] = indices[w]
            else:
                call_stack.pop()
                if lowlinks[v] == indices[v]:
                    comp: list[str] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    result.append(sorted(comp))
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlinks[v] < lowlinks[parent]:
                        lowlinks[parent] = lowlinks[v]

    result.sort(key=lambda c: (-len(c), c))
    return result


def _connected_components(nodes: list[str], undir: dict[str, set[str]]) -> list[list[str]]:
    """Find sorted connected components in an undirected adjacency map."""
    seen: set[str] = set()
    groups: list[list[str]] = []
    for u in nodes:
        if u in seen:
            continue
        comp: list[str] = []
        stk = [u]
        seen.add(u)
        while stk:
            cur = stk.pop()
            comp.append(cur)
            for nxt in undir[cur]:
                if nxt not in seen:
                    seen.add(nxt)
                    stk.append(nxt)
        groups.append(sorted(comp))
    groups.sort(key=lambda g: (-len(g), g))
    return groups


def decoupling_level_undir(adj: dict[str, set[str]], dr_percentile: float = 0.05) -> dict[str, Any]:
    """Exact unmodified exp1 undirected residual-component Decoupling Level."""
    n = len(adj)
    if n == 0:
        return {"dl_mo_2016": 0.0, "dr_space_size": 0, "dr_nodes": [], "indep_group_count": 0}
    rev = reverse_graph(adj)
    rev_reach = transitive_closure(rev)
    direct_fan_in = {u: len(rev[u]) for u in adj}
    k_dr = max(1, int(math.ceil(n * dr_percentile)))
    sorted_by_fi = sorted(adj.keys(), key=lambda u: (-direct_fan_in[u], -len(rev_reach[u]), u))
    dr_set = {u for u in sorted_by_fi[:k_dr] if direct_fan_in[u] >= 2}
    if not dr_set:
        dr_set = {sorted_by_fi[0]}

    indep_nodes = sorted(set(adj.keys()) - dr_set)
    undir: dict[str, set[str]] = {u: set() for u in indep_nodes}
    for u in indep_nodes:
        for v in adj[u]:
            if v in undir:
                undir[u].add(v)
                undir[v].add(u)
    groups = _connected_components(indep_nodes, undir)

    dl_mo = 0.0
    for g in groups:
        g_set = set(g)
        ext_deps: set[str] = set()
        for u in g:
            ext_deps.update(rev[u])
        ext_deps -= g_set
        ext_deps -= dr_set
        dl_mo += (len(g) / n) * (1.0 - (len(g) + len(ext_deps)) / n)
    dr_dependents: set[str] = set()
    for d in dr_set:
        dr_dependents.update(rev_reach[d])
    dl_mo += (len(dr_set) / n) * (1.0 - len(dr_dependents) / n)
    return {
        "dl_mo_2016": round(dl_mo, 4),
        "dr_space_size": len(dr_set),
        "dr_nodes": sorted(dr_set),
        "indep_group_count": len(groups),
        "largest_indep_group_size": len(groups[0]) if groups else 0,
        "largest_indep_group_share": round(len(groups[0]) / n, 4) if groups else 0.0,
        "singleton_indep_groups": sum(1 for g in groups if len(g) == 1),
    }


def _infer_drh_layers(adj: dict[str, set[str]]) -> dict[str, int]:
    """Assign topological layers on the SCC condensation (0 = foundational leaves/sinks)."""
    sccs = tarjan_sccs(adj)
    node_to_scc = {u: idx for idx, comp in enumerate(sccs) for u in comp}
    scc_adj: dict[int, set[int]] = {idx: set() for idx in range(len(sccs))}
    for u, vs in adj.items():
        su = node_to_scc[u]
        for v in vs:
            if v in node_to_scc:
                sv = node_to_scc[v]
                if su != sv:
                    scc_adj[su].add(sv)
    scc_layer: dict[int, int] = {}
    for idx in range(len(sccs)):
        if idx in scc_layer:
            continue
        stk: list[tuple[int, bool]] = [(idx, False)]
        while stk:
            cur, expanded = stk.pop()
            if cur in scc_layer:
                continue
            if not expanded:
                stk.append((cur, True))
                for dep in scc_adj[cur]:
                    if dep not in scc_layer:
                        stk.append((dep, False))
            else:
                scc_layer[cur] = 0 if not scc_adj[cur] else max(scc_layer[d] for d in scc_adj[cur]) + 1
    return {u: scc_layer[node_to_scc[u]] for u in adj}


def decoupling_level_drh(
    adj: dict[str, set[str]],
    strata_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """True direction-aware Design Rule Hierarchy DL (Mo et al. ICSE 2016 / Wong et al. 2009).

    Clean downward edges across strata (higher -> lower) preserve independence of
    sibling modules in the same or higher layers. Upward edges (lower -> higher),
    lateral coupling within a layer, and multi-node SCCs reduce DL_DRH.
    """
    n = len(adj)
    if n == 0:
        return {"dl_drh": 0.0, "layer_count": 0, "upward_edges": 0, "module_count": 0, "largest_module_size": 0}
    layers = (
        {u: int(strata_map[u]) for u in adj}
        if strata_map is not None and all(u in strata_map for u in adj)
        else _infer_drh_layers(adj)
    )
    rev = reverse_graph(adj)
    sccs = tarjan_sccs(adj)
    upward_edges = sum(1 for u, vs in adj.items() for v in vs if v in layers and layers[u] < layers[v])

    # Group nodes by SCCs plus undirected same-layer / upward edges (never downward!).
    undir: dict[str, set[str]] = {u: set() for u in adj}
    for comp in sccs:
        if len(comp) > 1:
            anchor = comp[0]
            for member in comp[1:]:
                undir[anchor].add(member)
                undir[member].add(anchor)
    for u, vs in adj.items():
        for v in vs:
            if v in adj and layers[u] <= layers[v]:
                undir[u].add(v)
                undir[v].add(u)
    modules = _connected_components(sorted(adj), undir)

    rev_reach = transitive_closure(rev)
    dl = 0.0
    for mod in modules:
        dep_union: set[str] = set()
        for u in mod:
            dep_union.update(rev_reach[u])
        dl += (len(mod) / n) * max(0.0, 1.0 - len(dep_union) / n)
    # Apply explicit upward-edge penalty factor when declared strata exist.
    total_edges = sum(len(vs) for vs in adj.values())
    if strata_map is not None and upward_edges and total_edges:
        dl *= max(0.0, 1.0 - upward_edges / total_edges)
    return {
        "dl_drh": round(dl, 4),
        "layer_count": len(set(layers.values())),
        "upward_edges": upward_edges,
        "module_count": len(modules),
        "largest_module_size": len(modules[0]) if modules else 0,
    }


def newman_modularity(adj: dict[str, set[str]], partition: dict[str, str]) -> float:
    """Compute directed Newman modularity Q against the declared subsystem partition."""
    m_tot = sum(len(vs) for vs in adj.values())
    if m_tot == 0:
        return 0.0
    fan_in: collections.Counter[str] = collections.Counter()
    for vs in adj.values():
        for v in vs:
            fan_in[v] += 1
    deg = {u: len(adj[u]) + fan_in[u] for u in adj}
    two_m = 2.0 * m_tot
    comm_nodes: dict[str, list[str]] = collections.defaultdict(list)
    for u in adj:
        comm_nodes[partition.get(u, "__unknown__")].append(u)
    q = 0.0
    for members in comm_nodes.values():
        e_ss = sum(1 for u in members for v in adj[u] if partition.get(v) == partition.get(u))
        a_s = sum(deg[u] for u in members) / two_m
        q += (e_ss / m_tot) - (a_s * a_s)
    return q


def _resolve_strata(manifest: dict[str, Any], sub_ids: list[str]) -> dict[str, int] | None:
    """Read declared subsystem strata from manifest; fail closed (None) if any sub lacks one."""
    declared: dict[str, int] = {}
    for sub in manifest.get("subsystems", []):
        sid = sub.get("id")
        val = sub.get("stratum")
        if isinstance(sid, str) and isinstance(val, int) and not isinstance(val, bool):
            declared[sid] = val
    if declared:
        if all(sid in declared for sid in sub_ids):
            return {sid: declared[sid] for sid in sub_ids}
        return None
    if all(sid in DEFAULT_STRATA for sid in sub_ids):
        return {sid: DEFAULT_STRATA[sid] for sid in sub_ids}
    return None


def _compute_ahi(sub_pc: float, dl_val: float, q_val: float, max_scc: int, n_subs: int) -> float:
    """Compute bounded [0, 100] composite Architecture Health Index."""
    dag_score = 1.0 if max_scc <= 1 else max(0.0, 1.0 - (max_scc - 1) / max(1, n_subs - 1))
    pc_score = max(0.0, 1.0 - sub_pc)
    q_norm = max(0.0, min(1.0, (q_val + 0.25) / 1.0))
    dl_clamped = max(0.0, min(1.0, dl_val))
    return round(100.0 * (0.30 * pc_score + 0.30 * dl_clamped + 0.20 * q_norm + 0.20 * dag_score), 2)


def _compute_subsystem_dsm(
    manifest: dict[str, Any],
    py_adj: dict[str, set[str]],
) -> tuple[dict[str, Any], float, int, int]:
    """Compute subsystem-level Python DSM, SCCs, modularity Q, and upward violations."""
    owner_of = {m: sub["id"] for sub in manifest.get("subsystems", []) for m in sub.get("py_modules", [])}
    sub_ids = sorted(sub["id"] for sub in manifest.get("subsystems", []))
    sub_adj: dict[str, set[str]] = {s: set() for s in sub_ids}
    intra_edges = inter_edges = 0
    for u, vs in py_adj.items():
        su = owner_of.get(u)
        for v in vs:
            sv = owner_of.get(v)
            if not su or not sv:
                continue
            if su == sv:
                intra_edges += 1
            else:
                inter_edges += 1
                sub_adj[su].add(sv)
    sub_pc, _ = propagation_cost(sub_adj)
    sub_sccs = tarjan_sccs(sub_adj)
    max_scc = max((len(c) for c in sub_sccs), default=0)
    declared_q = newman_modularity(py_adj, owner_of)
    strata = _resolve_strata(manifest, sub_ids)
    sub_dl_drh = decoupling_level_drh(sub_adj, strata_map=strata)
    sub_dl_undir = decoupling_level_undir(sub_adj, dr_percentile=0.1)
    upward: list[dict[str, Any]] = []
    missing_strata: list[str] = []
    if strata is not None:
        for u, vs in sorted(py_adj.items()):
            su = owner_of.get(u)
            for v in sorted(vs):
                sv = owner_of.get(v)
                if su and sv and su != sv and strata[su] < strata[sv]:
                    upward.append({
                        "from_mod": u, "from_sub": su, "from_stratum": strata[su],
                        "to_mod": v, "to_sub": sv, "to_stratum": strata[sv],
                    })
    else:
        declared_ids = {
            sub.get("id")
            for sub in manifest.get("subsystems", [])
            if isinstance(sub.get("id"), str) and isinstance(sub.get("stratum"), int) and not isinstance(sub.get("stratum"), bool)
        }
        missing_strata = [sid for sid in sub_ids if sid not in declared_ids and sid not in DEFAULT_STRATA]
        if not missing_strata:
            missing_strata = [sid for sid in sub_ids if sid not in declared_ids]
    data = {
        "subsystems": len(sub_ids), "intra_edges": intra_edges, "inter_edges": inter_edges,
        "propagation_cost_pct": round(sub_pc * 100, 2), "scc_count": len(sub_sccs),
        "max_scc_size": max_scc, "sccs": sub_sccs, "declared_newman_q": round(declared_q, 4),
        "decoupling_level_drh": sub_dl_drh["dl_drh"], "decoupling_level_undir": sub_dl_undir["dl_mo_2016"],
        "upward_stratum_violations_count": len(upward), "upward_stratum_violations": upward[:50],
        "missing_strata": missing_strata,
    }
    return data, sub_pc, max_scc, len(sub_ids)


def compute_dsm_report(
    manifest: dict[str, Any],
    py_mods: dict[str, dict[str, Any]],
    rust_items: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compute Python, Rust, and subsystem DSM metrics plus AHI scores."""
    mod_names = sorted(py_mods.keys())
    mod_set = set(mod_names)
    py_adj = {m: set(py_mods[m].get("imports", [])) & mod_set for m in mod_names}
    n_py = len(mod_names)
    py_pc, _ = propagation_cost(py_adj)
    py_rev = reverse_graph(py_adj)
    py_rev_reach = transitive_closure(py_rev)
    py_dl_undir = decoupling_level_undir(py_adj, dr_percentile=0.05)
    sub_ids = sorted(sub["id"] for sub in manifest.get("subsystems", []))
    strata = _resolve_strata(manifest, sub_ids)
    owner_of = {m: sub["id"] for sub in manifest.get("subsystems", []) for m in sub.get("py_modules", [])}
    mod_strata = (
        {m: strata[owner_of[m]] for m in mod_names if m in owner_of and owner_of[m] in strata}
        if strata is not None
        else None
    )
    if mod_strata is not None and len(mod_strata) != n_py:
        mod_strata = None
    py_dl_drh = decoupling_level_drh(py_adj, strata_map=mod_strata)
    hidden_bombs = [
        {
            "module": m, "direct_fan_in": len(py_rev[m]),
            "transitive_dependents": len(py_rev_reach[m]) - 1,
            "share_pct": round((len(py_rev_reach[m]) - 1) / max(1, n_py) * 100, 2),
        }
        for m in sorted(mod_names, key=lambda x: (-(len(py_rev_reach[x]) - 1), x))
        if len(py_rev[m]) <= 5 and n_py > 0 and (len(py_rev_reach[m]) - 1) >= 0.25 * n_py
    ]
    rs_names = sorted(rust_items.keys())
    rs_set = set(rs_names)
    rs_adj = {c: set(rust_items[c].get("deps", [])) & rs_set for c in rs_names}
    rs_pc, _ = propagation_cost(rs_adj)
    rs_sccs = tarjan_sccs(rs_adj)
    rs_max_scc = max((len(c) for c in rs_sccs), default=0)
    rs_owner = {
        rc: sub["id"]
        for sub in manifest.get("subsystems", [])
        for rc in list(sub.get("rust_crates", [])) + list(sub.get("rust_bins", []))
    }
    rs_strata = (
        {c: strata[rs_owner[c]] for c in rs_names if c in rs_owner and rs_owner[c] in strata}
        if strata is not None
        else None
    )
    rs_upward: list[dict[str, Any]] = []
    if strata is not None:
        for u, vs in sorted(rs_adj.items()):
            su = rs_owner.get(u)
            for v in sorted(vs):
                sv = rs_owner.get(v)
                if su and sv and su != sv and strata[su] < strata[sv]:
                    rs_upward.append({
                        "from_crate": u, "from_sub": su, "from_stratum": strata[su],
                        "to_crate": v, "to_sub": sv, "to_stratum": strata[sv],
                    })
    rs_dl_undir = decoupling_level_undir(rs_adj, dr_percentile=0.08)
    rs_dl_drh = decoupling_level_drh(
        rs_adj,
        strata_map=rs_strata if rs_strata and len(rs_strata) == len(rs_names) else None,
    )
    sub_data, sub_pc, max_scc, n_subs = _compute_subsystem_dsm(manifest, py_adj)
    return {
        "python_root": {
            "nodes": n_py, "edges": sum(len(vs) for vs in py_adj.values()),
            "propagation_cost_pct": round(py_pc * 100, 2),
            "decoupling_level_undir": py_dl_undir["dl_mo_2016"],
            "decoupling_level_drh": py_dl_drh["dl_drh"],
            "dr_space_size": py_dl_undir["dr_space_size"],
            "hidden_blast_bombs_count": len(hidden_bombs),
            "hidden_blast_bombs": hidden_bombs[:15],
        },
        "rust_workspace": {
            "nodes": len(rs_names), "edges": sum(len(vs) for vs in rs_adj.values()),
            "propagation_cost_pct": round(rs_pc * 100, 2),
            "decoupling_level_undir": rs_dl_undir["dl_mo_2016"],
            "decoupling_level_drh": rs_dl_drh["dl_drh"],
            "scc_count": len(rs_sccs),
            "max_scc_size": rs_max_scc,
            "sccs": rs_sccs,
            "upward_stratum_violations_count": len(rs_upward),
            "upward_stratum_violations": rs_upward[:50],
        },
        "subsystem_python": sub_data,
        "ahi_drh": _compute_ahi(sub_pc, sub_data["decoupling_level_drh"], sub_data["declared_newman_q"], max_scc, n_subs),
        "ahi_undir": _compute_ahi(sub_pc, py_dl_undir["dl_mo_2016"], sub_data["declared_newman_q"], max_scc, n_subs),
    }
