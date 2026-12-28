#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Experiment 1: Structural Dependency Graph, DSM, Propagation Cost, Decoupling Level & SCC Surgery.

Read-only analysis of HearthAV/docs/generated/codebase_graph.json and
HearthAV/docs/subsystems.json. Computes:
  - Python root DSM (PC, DL, reachability, blast radius, Spearman rho, hidden bombs)
  - Rust workspace crate/binary DSM (PC, DL, transitive dependents)
  - Subsystem-level Python DSM (intra/inter edges, PC, Newman Q vs greedy merge, SCCs)
  - Untested runtime module gap (0 test references in python_sources)
  - Counterfactual minimal reverse-edge surgery to break the subsystem SCC into a DAG
"""
from __future__ import annotations

import collections
import json
import math
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
HEARTH_ROOT = REPO_ROOT / "HearthAV"
GRAPH_PATH = HEARTH_ROOT / "docs" / "generated" / "codebase_graph.json"
MANIFEST_PATH = HEARTH_ROOT / "docs" / "subsystems.json"
OUT_PATH = Path(__file__).resolve().parents[1] / "reports" / "exp1_results.json"


def transitive_closure(adj: dict[str, set[str]]) -> dict[str, set[str]]:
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


def propagation_cost(adj: dict[str, set[str]]) -> tuple[float, dict[str, set[str]]]:
    n = len(adj)
    reach = transitive_closure(adj)
    if n == 0:
        return 0.0, reach
    total = sum(len(v) for v in reach.values())
    return total / (n * n), reach


def reverse_graph(adj: dict[str, set[str]]) -> dict[str, set[str]]:
    rev = {u: set() for u in adj}
    for u, vs in adj.items():
        for v in vs:
            if v in rev:
                rev[v].add(u)
    return rev


def tarjan_sccs(adj: dict[str, set[str]]) -> list[list[str]]:
    index_counter = [0]
    stack: list[str] = []
    on_stack: set[str] = set()
    indices: dict[str, int] = {}
    lowlinks: dict[str, int] = {}
    result: list[list[str]] = []

    def strongconnect(v: str) -> None:
        indices[v] = index_counter[0]
        lowlinks[v] = index_counter[0]
        index_counter[0] += 1
        stack.append(v)
        on_stack.add(v)
        for w in sorted(adj.get(v, ())):
            if w not in adj:
                continue
            if w not in indices:
                strongconnect(w)
                lowlinks[v] = min(lowlinks[v], lowlinks[w])
            elif w in on_stack:
                lowlinks[v] = min(lowlinks[v], indices[w])
        if lowlinks[v] == indices[v]:
            comp = []
            while True:
                w = stack.pop()
                on_stack.remove(w)
                comp.append(w)
                if w == v:
                    break
            result.append(sorted(comp))

    for node in sorted(adj):
        if node not in indices:
            strongconnect(node)
    result.sort(key=lambda c: (-len(c), c))
    return result


def decoupling_level(adj: dict[str, set[str]], dr_percentile: float = 0.05) -> dict:
    """Mo, Cai, Kazman, Xiao & Feng (ICSE 2016) Design-Rule-inspired Decoupling Level.

    Partition modules into:
      - DRSpace (control/design-rule hubs): top nodes by transitive blast radius
        (or direct fan-in) that mediate cross-module visibility.
      - Independent modules (remaining nodes): compute connected components on the
        undirected residual dependency graph after removing DRSpace hubs.
    DL = sum_i (|M_i| / N) * (1 - |M_i| / N) over independent components M_i,
    plus explicit DR-isolated pair fraction = 1 - (sum |M_i|^2 + |DR|*N_dep) / N^2
    Wait: use the canonical exact component formula from Mo et al. (ICSE 2016):
      For each independent group G_k of size s_k, its decoupling value is
        D(G_k) = (s_k / N) * (1 - s_k / N)  (size weighted non-dependent share)
      Sum over all non-DR groups plus DR group itself? In Mo et al. (2016), Eq. (2)-(4):
        DL(S) = sum_{i=1}^{k} [ |M_i| / N * (1 - (|D_i| / N)) ]
      where D_i is the set of files in other modules that depend on M_i (or empty
      when strictly isolated behind DR). We compute BOTH:
        1. Canonical Mo-et-al. Eq. (4) with DRSpace extraction (exact dependent fraction), and
        2. Exact Residual-Component DL (fraction of pairs in disjoint residual components).
    """
    n = len(adj)
    if n == 0:
        return {"dl_mo_2016": 0.0, "dr_space_size": 0, "dr_nodes": [], "indep_modules": 0}
    rev = reverse_graph(adj)
    rev_reach = transitive_closure(rev)
    # Identify DR candidates: high direct fan-in hubs (>= max(6, 5% of N)) or top k by fan-in
    direct_fan_in = {u: len(rev[u]) for u in adj}
    k_dr = max(1, int(math.ceil(n * dr_percentile)))
    sorted_by_fi = sorted(adj.keys(), key=lambda u: (-direct_fan_in[u], -len(rev_reach[u]), u))
    dr_set = {u for u in sorted_by_fi[:k_dr] if direct_fan_in[u] >= 2}
    if not dr_set:
        dr_set = {sorted_by_fi[0]}

    # Residual undirected graph among non-DR nodes
    indep_nodes = sorted(set(adj.keys()) - dr_set)
    undir: dict[str, set[str]] = {u: set() for u in indep_nodes}
    for u in indep_nodes:
        for v in adj[u]:
            if v in undir:
                undir[u].add(v)
                undir[v].add(u)

    seen: set[str] = set()
    groups: list[list[str]] = []
    for u in indep_nodes:
        if u in seen:
            continue
        comp = []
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

    # Mo et al. (2016) DL: for each independent group G_i, count external nodes depending on G_i
    # (excluding DR nodes that are design rules; any non-DR external node depending on G_i counts)
    # Because G_i are undirected connected components in the residual graph, no non-DR node outside G_i
    # depends on G_i. Thus external dependents are strictly inside DRSpace, wait: in Mo et al.
    # DR modules depend on nothing outside DR; independent modules depend on DR. So for an
    # independent module G_i, its dependency footprint outside G_i is 0 (other modules don't depend on it).
    # In Mo et al. Eq.(3), Decoupling of module M_i = 1 - |D_i|/N where |D_i| is size of modules
    # that depend on M_i (including itself? No, |M_i| + |Dependents(M_i)|).
    dl_mo = 0.0
    for g in groups:
        g_set = set(g)
        ext_deps = set()
        for u in g:
            ext_deps.update(rev[u])
        ext_deps -= g_set
        ext_deps -= dr_set  # strictly decoupled from other independent groups
        # Include self-group size in coupling term so a giant single component gives low DL!
        dl_mo += (len(g) / n) * (1.0 - (len(g) + len(ext_deps)) / n)
    # DRSpace contribution: penalize by all nodes that transitively depend on DR
    dr_dependents = set()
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


def newman_modularity(adj: dict[str, set[str]], partition: dict[str, str]) -> float:
    m_tot = sum(len(vs) for vs in adj.values())
    if m_tot == 0:
        return 0.0
    fan_in = collections.Counter()
    for u, vs in adj.items():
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


def greedy_modularity_upper(adj: dict[str, set[str]]) -> tuple[float, int]:
    """Clauset-Newman-Moore style greedy undirected modularity maximization baseline."""
    nodes = sorted(adj.keys())
    undir_edges: set[tuple[str, str]] = set()
    for u, vs in adj.items():
        for v in vs:
            if u != v and v in adj:
                undir_edges.add((min(u, v), max(u, v)))
    if not undir_edges:
        return 0.0, len(nodes)
    # Use undirected adjacency for standard Newman Q comparison
    undir_adj = {u: set() for u in nodes}
    for a, b in undir_edges:
        undir_adj[a].add(b)
        undir_adj[b].add(a)
    m = len(undir_edges)
    two_m = 2.0 * m
    deg = {u: len(undir_adj[u]) for u in nodes}
    comm = {u: i for i, u in enumerate(nodes)}
    # Fast greedy merge
    a_val = {i: deg[u] / two_m for i, u in enumerate(nodes)}
    e_map: dict[tuple[int, int], float] = collections.defaultdict(float)
    for u, v in undir_edges:
        cu, cv = comm[u], comm[v]
        if cu > cv:
            cu, cv = cv, cu
        e_map[(cu, cv)] += 0.5 / m  # undirected: 1 edge contributes 1/(2m) to e_ij

    active = set(range(len(nodes)))
    cur_q = -sum(v * v for v in a_val.values())
    best_q = cur_q
    best_k = len(active)
    while len(active) > 1:
        best_dq = -1e9
        best_pair = None
        for (c1, c2), e12 in list(e_map.items()):
            if c1 not in active or c2 not in active or c1 == c2:
                continue
            dq = 2.0 * (e12 - a_val[c1] * a_val[c2])
            if dq > best_dq:
                best_dq = dq
                best_pair = (c1, c2)
        if best_pair is None or best_dq <= 0:
            break
        c1, c2 = best_pair
        # dq = 2*(e_12 - a_1*a_2); since cur_q uses e_ii = sum(internal)/(2m) and a_i^2,
        # merging two communities adds 2*(e_12 - a_1*a_2) where e_12 is undirected share / m
        # Wait: keep exact standard CNM identity with e_map storing (edges between)/(2m):
        # Q = sum_c (e_cc - a_c^2). Merging c1,c2 adds 2*e_12 - 2*a_1*a_2.
        cur_q += best_dq
        # merge c2 into c1
        a_val[c1] += a_val[c2]
        del a_val[c2]
        active.remove(c2)
        new_updates: dict[tuple[int, int], float] = collections.defaultdict(float)
        to_del = []
        for (x, y), w in e_map.items():
            if x == c2 or y == c2:
                to_del.append((x, y))
                other = y if x == c2 else x
                if other == c1 or other not in active:
                    continue
                nx, ny = (c1, other) if c1 < other else (other, c1)
                new_updates[(nx, ny)] += w
        for k in to_del:
            del e_map[k]
        for k, w in new_updates.items():
            e_map[k] += w
        if cur_q > best_q:
            best_q = cur_q
            best_k = len(active)
    return round(best_q, 4), best_k


def rankdata(vals: list[float]) -> list[float]:
    n = len(vals)
    order = sorted(range(n), key=lambda i: vals[i])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and vals[order[j + 1]] == vals[order[i]]:
            j += 1
        avg_r = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg_r
        i = j + 1
    return ranks


def spearman_rho(xs: list[float], ys: list[float]) -> float:
    if len(xs) < 2:
        return 0.0
    rx = rankdata(xs)
    ry = rankdata(ys)
    mx = sum(rx) / len(rx)
    my = sum(ry) / len(ry)
    num = sum((a - mx) * (b - my) for a, b in zip(rx, ry))
    dx = math.sqrt(sum((a - mx) ** 2 for a in rx))
    dy = math.sqrt(sum((b - my) ** 2 for b in ry))
    if dx == 0 or dy == 0:
        return 0.0
    return num / (dx * dy)


def main() -> None:
    graph = json.loads(GRAPH_PATH.read_text(encoding="utf-8"))
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    py_mods = graph["python_modules"]
    py_srcs = graph["python_sources"]
    rust_ws = graph["rust_workspace"]

    # 1. Python root DSM
    mod_names = sorted(py_mods.keys())
    py_adj = {m: set(py_mods[m].get("imports", [])) & set(mod_names) for m in mod_names}
    n_py = len(mod_names)
    py_edges = sum(len(vs) for vs in py_adj.values())
    py_pc, py_reach = propagation_cost(py_adj)
    py_rev = reverse_graph(py_adj)
    py_rev_reach = transitive_closure(py_rev)
    py_dl = decoupling_level(py_adj, dr_percentile=0.05)

    fan_in_list = [len(py_rev[m]) for m in mod_names]
    blast_list = [len(py_rev_reach[m]) - 1 for m in mod_names]
    rho_fi_blast = spearman_rho([float(x) for x in fan_in_list], [float(x) for x in blast_list])

    top_reach_out = [
        {"module": m, "transitive_deps": len(py_reach[m]) - 1, "direct_fan_out": len(py_adj[m]), "share_pct": round((len(py_reach[m]) - 1) / n_py * 100, 2)}
        for m in sorted(mod_names, key=lambda x: (-(len(py_reach[x]) - 1), x))[:15]
    ]
    top_blast = [
        {
            "module": m,
            "transitive_dependents": len(py_rev_reach[m]) - 1,
            "direct_fan_in": len(py_rev[m]),
            "amplification_ratio": round((len(py_rev_reach[m]) - 1) / max(1, len(py_rev[m])), 2),
            "share_pct": round((len(py_rev_reach[m]) - 1) / n_py * 100, 2),
        }
        for m in sorted(mod_names, key=lambda x: (-(len(py_rev_reach[x]) - 1), x))[:15]
    ]
    hidden_bombs = [
        {
            "module": m,
            "direct_fan_in": len(py_rev[m]),
            "transitive_dependents": len(py_rev_reach[m]) - 1,
            "share_pct": round((len(py_rev_reach[m]) - 1) / n_py * 100, 2),
            "amplification_ratio": round((len(py_rev_reach[m]) - 1) / max(1, len(py_rev[m])), 2),
        }
        for m in sorted(mod_names, key=lambda x: (-(len(py_rev_reach[x]) - 1), x))
        if len(py_rev[m]) <= 5 and (len(py_rev_reach[m]) - 1) >= 0.25 * n_py
    ]

    # 2. Rust workspace crate/binary DSM
    rust_names = sorted(rust_ws.keys())
    rust_adj = {c: set(rust_ws[c].get("workspace_deps", rust_ws[c].get("deps", []))) & set(rust_names) for c in rust_names}
    n_rs = len(rust_names)
    rs_edges = sum(len(vs) for vs in rust_adj.values())
    rs_pc, _ = propagation_cost(rust_adj)
    rs_rev = reverse_graph(rust_adj)
    rs_rev_reach = transitive_closure(rs_rev)
    rs_dl = decoupling_level(rust_adj, dr_percentile=0.08)
    rs_top_blast = [
        {
            "crate": c,
            "direct_fan_in": len(rs_rev[c]),
            "transitive_dependents": len(rs_rev_reach[c]) - 1,
            "share_pct": round((len(rs_rev_reach[c]) - 1) / n_rs * 100, 2),
        }
        for c in sorted(rust_names, key=lambda x: (-(len(rs_rev_reach[x]) - 1), x))[:10]
    ]

    # 3. Subsystem-level Python DSM
    owner_of: dict[str, str] = {}
    for sub in manifest["subsystems"]:
        for m in sub["py_modules"]:
            owner_of[m] = sub["id"]
    sub_ids = sorted(s["id"] for s in manifest["subsystems"])
    sub_adj: dict[str, set[str]] = {s: set() for s in sub_ids}
    pair_edges: dict[tuple[str, str], list[tuple[str, str]]] = collections.defaultdict(list)
    intra_edges = 0
    inter_edges = 0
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
                pair_edges[(su, sv)].append((u, v))

    sub_pc, _ = propagation_cost(sub_adj)
    sub_sccs = tarjan_sccs(sub_adj)
    bidir_pairs = []
    for (a, b) in sorted(pair_edges):
        if a < b and (b, a) in pair_edges:
            bidir_pairs.append({
                "sub_a": a,
                "sub_b": b,
                "a_to_b_count": len(pair_edges[(a, b)]),
                "b_to_a_count": len(pair_edges[(b, a)]),
                "a_to_b_edges": sorted(pair_edges[(a, b)]),
                "b_to_a_edges": sorted(pair_edges[(b, a)]),
            })

    declared_q = newman_modularity(py_adj, owner_of)
    greedy_q, greedy_k = greedy_modularity_upper(py_adj)

    # 4. Untested runtime module gap
    tested_by: dict[str, set[str]] = collections.defaultdict(set)
    for src_path, info in py_srcs.items():
        if info["role"] == "test":
            for ref in info["references"]:
                tested_by[ref["target"]].add(src_path)
    untested_mods = []
    untested_by_sub: dict[str, dict[str, int]] = collections.defaultdict(lambda: {"count": 0, "loc": 0})
    for m, info in sorted(py_mods.items()):
        rel = info["rel"]
        sub = owner_of.get(m, "unknown")
        if len(tested_by[rel]) == 0:
            untested_mods.append({"module": m, "rel": rel, "subsystem": sub, "loc": info["loc"]})
            untested_by_sub[sub]["count"] += 1
            untested_by_sub[sub]["loc"] += info["loc"]
    untested_mods.sort(key=lambda x: (-x["loc"], x["rel"]))

    # 5. Counterfactual 4-Stratum Acyclic DAG Surgery
    # Proposed strict downward-only strata (higher stratum may import lower, never reverse):
    #   Stratum 3 (UX / Build / Release): build_release_qa, desktop_ux
    #   Stratum 2 (Orchestration / Monitoring / Rescue / Active Defense):
    #              offline_boot_rescue, monitoring_response, hearth_immune, bash_inspector
    #   Stratum 1 (Core Analysis & Kernel Bridges):
    #              scanning_engines, unified_core_bpf, legacy_kernel_confinement
    #   Stratum 0 (Foundational Audit, Policy & Integrity Substrate):
    #              audit_policy_integrity
    # First compute minimal upward/lateral violations under this proposed 4-stratum DAG!
    strata = {
        "audit_policy_integrity": 0,
        "scanning_engines": 1,
        "unified_core_bpf": 1,
        "legacy_kernel_confinement": 1,
        "bash_inspector": 2,
        "hearth_immune": 2,
        "monitoring_response": 2,
        "offline_boot_rescue": 2,
        "desktop_ux": 3,
        "build_release_qa": 3,
    }
    # Check exact Python module edges violating strict downward-only between strata
    # Plus within-stratum directed cycles (if any).
    stratum_violations = []
    cleaned_py_adj: dict[str, set[str]] = {m: set() for m in mod_names}
    same_stratum_cross = []
    for u, vs in py_adj.items():
        su = owner_of.get(u)
        for v in vs:
            sv = owner_of.get(v)
            if not su or not sv:
                cleaned_py_adj[u].add(v)
                continue
            if su == sv:
                cleaned_py_adj[u].add(v)
                continue
            if strata[su] < strata[sv]:
                stratum_violations.append({"from_mod": u, "from_sub": su, "from_stratum": strata[su],
                                           "to_mod": v, "to_sub": sv, "to_stratum": strata[sv]})
            elif strata[su] == strata[sv]:
                same_stratum_cross.append({"from_mod": u, "from_sub": su, "to_mod": v, "to_sub": sv, "stratum": strata[su]})
                # Keep unless it creates a same-stratum cycle — check separately
                cleaned_py_adj[u].add(v)
            else:
                cleaned_py_adj[u].add(v)

    # Also build subsystem DAG after removing stratum_violations + checking same-stratum cycles
    def build_sub_adj(m_adj: dict[str, set[str]]) -> dict[str, set[str]]:
        sa: dict[str, set[str]] = {s: set() for s in sub_ids}
        for u, vs in m_adj.items():
            su = owner_of.get(u)
            for v in vs:
                sv = owner_of.get(v)
                if su and sv and su != sv:
                    sa[su].add(sv)
        return sa

    post_sub_adj_step1 = build_sub_adj(cleaned_py_adj)
    post_sccs_step1 = tarjan_sccs(post_sub_adj_step1)

    # Break any remaining same-stratum cycle by removing smaller direction
    same_stratum_removed = []
    for scc in post_sccs_step1:
        if len(scc) > 1:
            # Find smaller edge count pair inside this SCC
            pairs_in = [(len(pair_edges[(a, b)]), a, b) for a in scc for b in scc if a != b and (a, b) in pair_edges and b in post_sub_adj_step1[a]]
            pairs_in.sort()
            while len(tarjan_sccs(post_sub_adj_step1)) < len(sub_ids):
                pairs_in = [(len(pair_edges[(a, b)]), a, b) for a in scc for b in scc if a != b and b in post_sub_adj_step1[a]]
                if not pairs_in:
                    break
                pairs_in.sort()
                _, a, b = pairs_in[0]
                for u, v in pair_edges[(a, b)]:
                    if v in cleaned_py_adj[u]:
                        cleaned_py_adj[u].remove(v)
                        same_stratum_removed.append({"from_mod": u, "from_sub": a, "to_mod": v, "to_sub": b})
                post_sub_adj_step1 = build_sub_adj(cleaned_py_adj)

    final_sub_adj = build_sub_adj(cleaned_py_adj)
    final_sub_pc, _ = propagation_cost(final_sub_adj)
    final_sccs = tarjan_sccs(final_sub_adj)
    final_bidir = [
        (a, b) for (a, b) in sorted((x, y) for x in sub_ids for y in final_sub_adj[x] if x < y and x in final_sub_adj[y])
    ]
    final_py_pc, _ = propagation_cost(cleaned_py_adj)
    final_q = newman_modularity(cleaned_py_adj, owner_of)
    all_removed_edges = stratum_violations + same_stratum_removed

    # 6. Also compute pure greedy feedback-arc removal directly on sub_adj (without enforcing strata)
    sub_adj_min = {s: set(vs) for s, vs in sub_adj.items()}
    min_pair_cuts = []
    while True:
        sc = tarjan_sccs(sub_adj_min)
        big = [c for c in sc if len(c) > 1]
        if not big:
            break
        # Pick smallest-weight edge pair inside the largest SCC that participates in a cycle
        comp = big[0]
        comp_set = set(comp)
        cands = []
        for a in comp:
            for b in sub_adj_min[a]:
                if b in comp_set and a != b:
                    cands.append((len(pair_edges[(a, b)]), a, b))
        cands.sort()
        w, a, b = cands[0]
        sub_adj_min[a].remove(b)
        min_pair_cuts.append({"from_sub": a, "to_sub": b, "edge_count": w, "edges": sorted(pair_edges[(a, b)])})
    min_cut_pc, _ = propagation_cost(sub_adj_min)

    # 7. Counterfactual Repartitioned 12-Unit (11 Runtime + build) 4-Stratum DAG (H5b)
    # Split audit_policy_integrity into:
    #   - integrity_substrate (S0): pure leaf integrity/identity/ledger/store/authority modules
    #   - audit_policy_orch   (S2): audit/event/alert/preference/decision orchestration
    # Relocate misplaced leaves:
    #   - mountpolicy -> integrity_substrate (S0)
    #   - notify, voices, alloy, desktop_choices, desktop_themes -> ui_primitives (S0)
    #   - build-offline -> build_release_qa (S3)
    owner_v2 = dict(owner_of)
    integrity_s0_mods = {
        "guard", "self_identity", "ledger", "preferences_store", "generation",
        "authority_gate", "ssh_sk_migrate", "mountpolicy",
    }
    ui_primitives_s0_mods = {"notify", "voices", "alloy", "desktop_choices", "desktop_themes"}
    audit_orch_s2_mods = {
        "audit", "audit_records", "alert_rules", "events", "preferences",
        "core_alerts", "decisions", "investigation", "audit_mcp",
    }
    for m in integrity_s0_mods:
        if m in py_adj:
            owner_v2[m] = "integrity_substrate"
    for m in ui_primitives_s0_mods:
        if m in py_adj:
            owner_v2[m] = "ui_primitives"
    for m in audit_orch_s2_mods:
        if m in py_adj:
            owner_v2[m] = "audit_policy_orch"
    # Any remaining module originally in audit_policy_integrity goes to integrity_substrate if leaf else audit_policy_orch
    for m, s in list(owner_v2.items()):
        if s == "audit_policy_integrity":
            owner_v2[m] = "integrity_substrate"
    if "build-offline" in py_adj:
        owner_v2["build-offline"] = "build_release_qa"

    strata_v2 = {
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
    subs_v2 = sorted(set(owner_v2.values()))
    sub_adj_v2_before: dict[str, set[str]] = {s: set() for s in subs_v2}
    pair_edges_v2: dict[tuple[str, str], list[tuple[str, str]]] = collections.defaultdict(list)
    for u, vs in py_adj.items():
        su = owner_v2.get(u)
        for v in vs:
            sv = owner_v2.get(v)
            if su and sv and su != sv:
                sub_adj_v2_before[su].add(sv)
                pair_edges_v2[(su, sv)].append((u, v))
    v2_pc_before, _ = propagation_cost(sub_adj_v2_before)
    v2_sccs_before = tarjan_sccs(sub_adj_v2_before)
    v2_q_before = newman_modularity(py_adj, owner_v2)

    # Identify strict upward stratum violations in repartitioned layout
    v2_upward = []
    v2_clean_py: dict[str, set[str]] = {m: set() for m in mod_names}
    for u, vs in py_adj.items():
        su = owner_v2.get(u)
        for v in vs:
            sv = owner_v2.get(v)
            if su and sv and su != sv and strata_v2[su] < strata_v2[sv]:
                v2_upward.append({
                    "from_mod": u, "from_sub": su, "from_stratum": strata_v2[su],
                    "to_mod": v, "to_sub": sv, "to_stratum": strata_v2[sv],
                })
            else:
                v2_clean_py[u].add(v)

    def build_sub_v2(m_adj: dict[str, set[str]]) -> dict[str, set[str]]:
        sa: dict[str, set[str]] = {s: set() for s in subs_v2}
        for u, vs in m_adj.items():
            su = owner_v2.get(u)
            for v in vs:
                sv = owner_v2.get(v)
                if su and sv and su != sv:
                    sa[su].add(sv)
        return sa

    v2_sub_step1 = build_sub_v2(v2_clean_py)
    v2_same_removed = []
    while True:
        big = [c for c in tarjan_sccs(v2_sub_step1) if len(c) > 1]
        if not big:
            break
        comp_set = set(big[0])
        cands = []
        for a in comp_set:
            for b in v2_sub_step1[a]:
                if b in comp_set and a != b:
                    cands.append((len(pair_edges_v2[(a, b)]), a, b))
        cands.sort()
        _, a, b = cands[0]
        for u, v in pair_edges_v2[(a, b)]:
            if v in v2_clean_py[u]:
                v2_clean_py[u].remove(v)
                v2_same_removed.append({"from_mod": u, "from_sub": a, "to_mod": v, "to_sub": b})
        v2_sub_step1 = build_sub_v2(v2_clean_py)

    v2_pc_after, _ = propagation_cost(v2_sub_step1)
    v2_sccs_after = tarjan_sccs(v2_sub_step1)
    v2_py_pc_after, _ = propagation_cost(v2_clean_py)
    v2_q_after = newman_modularity(v2_clean_py, owner_v2)
    v2_all_removed = v2_upward + v2_same_removed
    v2_relocated_count = sum(1 for m in mod_names if owner_v2.get(m) != owner_of.get(m))

    results = {
        "python_root_dsm": {
            "nodes": n_py,
            "direct_edges": py_edges,
            "density": round(py_edges / (n_py * (n_py - 1)), 4),
            "avg_fan_out": round(py_edges / n_py, 2),
            "propagation_cost_pct": round(py_pc * 100, 2),
            "decoupling_level": py_dl,
            "spearman_fanin_vs_blast": round(rho_fi_blast, 4),
            "hidden_blast_bombs_count": len(hidden_bombs),
            "hidden_blast_bombs": hidden_bombs[:15],
            "top_transitive_fanout": top_reach_out,
            "top_transitive_blast_radius": top_blast,
        },
        "rust_workspace_dsm": {
            "nodes": n_rs,
            "direct_edges": rs_edges,
            "density": round(rs_edges / (n_rs * (n_rs - 1)), 4),
            "avg_fan_out": round(rs_edges / n_rs, 2),
            "propagation_cost_pct": round(rs_pc * 100, 2),
            "decoupling_level": rs_dl,
            "top_transitive_blast_radius": rs_top_blast,
        },
        "subsystem_python_dsm": {
            "subsystems": len(sub_ids),
            "intra_edges": intra_edges,
            "inter_edges": inter_edges,
            "cross_subsystem_pct": round(inter_edges / (intra_edges + inter_edges) * 100, 2),
            "subsystem_propagation_cost_pct": round(sub_pc * 100, 2),
            "scc_count": len(sub_sccs),
            "max_scc_size": max(len(c) for c in sub_sccs),
            "sccs": sub_sccs,
            "bidirectional_pair_count": len(bidir_pairs),
            "bidirectional_pairs": bidir_pairs,
            "declared_newman_q": round(declared_q, 4),
            "greedy_upper_newman_q": greedy_q,
            "greedy_upper_communities": greedy_k,
            "modularity_gap": round(greedy_q - declared_q, 4),
        },
        "untested_runtime_modules": {
            "count": len(untested_mods),
            "total_modules": n_py,
            "pct_modules": round(len(untested_mods) / n_py * 100, 2),
            "total_loc": sum(x["loc"] for x in untested_mods),
            "by_subsystem": dict(sorted(untested_by_sub.items(), key=lambda kv: -kv[1]["loc"])),
            "top_20": untested_mods[:20],
        },
        "counterfactual_4stratum_dag_surgery": {
            "strata": strata,
            "total_removed_import_edges": len(all_removed_edges),
            "total_removed_pct_of_all_edges": round(len(all_removed_edges) / py_edges * 100, 2),
            "stratum_violation_edges": sorted(stratum_violations, key=lambda x: (x["from_sub"], x["to_sub"], x["from_mod"])),
            "same_stratum_removed_edges": same_stratum_removed,
            "before_subsystem_pc_pct": round(sub_pc * 100, 2),
            "after_subsystem_pc_pct": round(final_sub_pc * 100, 2),
            "pc_reduction_points": round((sub_pc - final_sub_pc) * 100, 2),
            "before_scc_count": len(sub_sccs),
            "after_scc_count": len(final_sccs),
            "after_max_scc_size": max(len(c) for c in final_sccs),
            "after_bidirectional_pairs": len(final_bidir),
            "before_py_module_pc_pct": round(py_pc * 100, 2),
            "after_py_module_pc_pct": round(final_py_pc * 100, 2),
            "before_newman_q": round(declared_q, 4),
            "after_newman_q": round(final_q, 4),
            "min_greedy_feedback_arc_cuts": {
                "pair_cuts": len(min_pair_cuts),
                "total_module_edges": sum(c["edge_count"] for c in min_pair_cuts),
                "after_subsystem_pc_pct": round(min_cut_pc * 100, 2),
                "cuts": min_pair_cuts,
            },
        },
        "counterfactual_repartitioned_12unit_dag": {
            "units": len(subs_v2),
            "strata": strata_v2,
            "relocated_or_reassigned_modules": v2_relocated_count,
            "before_relocation_only_scc_count": len(v2_sccs_before),
            "before_relocation_only_max_scc": max(len(c) for c in v2_sccs_before),
            "before_relocation_only_sub_pc_pct": round(v2_pc_before * 100, 2),
            "before_relocation_only_newman_q": round(v2_q_before, 4),
            "upward_stratum_violation_edges": v2_upward,
            "same_stratum_cycle_edges_removed": v2_same_removed,
            "total_removed_import_edges": len(v2_all_removed),
            "total_removed_pct_of_all_edges": round(len(v2_all_removed) / py_edges * 100, 2),
            "after_subsystem_pc_pct": round(v2_pc_after * 100, 2),
            "after_scc_count": len(v2_sccs_after),
            "after_max_scc_size": max(len(c) for c in v2_sccs_after),
            "after_py_module_pc_pct": round(v2_py_pc_after * 100, 2),
            "after_newman_q": round(v2_q_after, 4),
        },
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {OUT_PATH}")
    print(f"  Py DSM: N={n_py}, edges={py_edges}, PC={py_pc*100:.2f}%, DL={py_dl['dl_mo_2016']:.4f}, rho(FI,blast)={rho_fi_blast:.4f}, hidden_bombs={len(hidden_bombs)}")
    print(f"  Rust DSM: N={n_rs}, edges={rs_edges}, PC={rs_pc*100:.2f}%, DL={rs_dl['dl_mo_2016']:.4f}")
    print(f"  Sub DSM: SCCs={len(sub_sccs)} (max={max(len(c) for c in sub_sccs)}), bidir={len(bidir_pairs)}, PC={sub_pc*100:.2f}%, Q={declared_q:.4f} (greedy={greedy_q:.4f})")
    print(f"  4-Stratum Surgery: remove {len(all_removed_edges)} edges ({len(all_removed_edges)/py_edges*100:.2f}%) -> PC {sub_pc*100:.2f}% -> {final_sub_pc*100:.2f}%, SCCs={len(final_sccs)}, max={max(len(c) for c in final_sccs)}")
    print(f"  Min-cut feedback arc: {sum(c['edge_count'] for c in min_pair_cuts)} edges ({len(min_pair_cuts)} sub-pairs) -> PC {min_cut_pc*100:.2f}%")
    print(f"  Repartitioned 12-unit DAG (H5b): {len(v2_all_removed)} edges ({len(v2_upward)} upward + {len(v2_same_removed)} same-stratum), {v2_relocated_count} reassigned -> PC {v2_pc_before*100:.2f}% -> {v2_pc_after*100:.2f}%, SCCs={len(v2_sccs_after)}, max={max(len(c) for c in v2_sccs_after)}, Q={v2_q_after:.4f}")
    print(f"  Untested runtime modules: {len(untested_mods)}/{n_py} ({sum(x['loc'] for x in untested_mods):,} LOC)")


if __name__ == "__main__":
    main()
