# SPDX-License-Identifier: GPL-2.0-only
"""SHA-256 cached Python source-graph, audit-flow, shipment, and CLI wrappers.

Keeps ``gen_docs.py`` thin while reusing ``python_graph`` and ``shipments``
semantics without re-parsing unchanged files on warm runs.
"""
from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Any

from .cache_store import CacheStore, read_and_hash, source_directories
from .extract_py import _resolve_py


def _source_role_and_owner(
    name: str,
    owners: dict[str, str],
    entrypoints: dict[str, str],
    folders: dict[str, str],
    folder_owners: dict[str, str | None],
    flat_set: set[str],
    shipments: dict[str, Any],
    is_test_fn: Any,
) -> tuple[str | None, str]:
    parent_s, _, base_s = name.rpartition("/")
    owner = (owners.get(base_s) if name in flat_set else owners.get(name)) or entrypoints.get(name)
    if not owner:
        if parent_s not in folder_owners:
            cur = parent_s
            found = None
            while cur:
                if cur in folders:
                    found = folders[cur]
                    break
                cur, _, _ = cur.rpartition("/")
            folder_owners[parent_s] = found
        owner = folder_owners[parent_s]
    if is_test_fn(Path(name)):
        role = "test"
    elif not owner:
        raise ValueError(f"Unclassified Python source: HearthAV/{name} — update docs/subsystems.json")
    elif name in entrypoints:
        role = "entrypoint"
    elif base_s.startswith("build-") or "sound_design" in parent_s.split("/"):
        role = "build"
    elif name in shipments:
        role = "runtime"
    elif owner == "build_release_qa":
        role = "build"
    else:
        role = "other"
    return owner, role


def cached_source_index(
    hearth_root: Path,
    manifest: dict[str, Any],
    shipments: dict[str, dict[str, str]],
    python_graph_mod: Any,
    cache: CacheStore | None = None,
) -> dict[str, dict[str, Any]]:
    """Build ``python_graph.source_index`` with per-file SHA-256 reference caching."""
    owners: dict[str, str] = {}
    folders: dict[str, str] = {}
    entrypoints: dict[str, str] = {}
    for sub in manifest["subsystems"]:
        owner = sub["id"]
        for name in sub["py_modules"]:
            owners[name + ".py"] = owner
        for name in sub.get("py_entrypoints", ()):
            if name in entrypoints:
                raise ValueError(f"Duplicate entrypoint owner for {name}")
            entrypoints[name] = owner
        for folder in sub["subdirs"] + ["core/crates/" + n for n in sub["rust_crates"]] + [
            "core/bins/" + n for n in sub["rust_bins"]
        ]:
            if folder in folders:
                raise ValueError(f"Duplicate directory owner for {folder}")
            folders[folder] = owner

    directories = source_directories(hearth_root, cache) if cache and cache.enabled else None
    names = python_graph_mod.python_paths(hearth_root, entrypoints, directories=directories)
    paths = set(names)
    flat = python_graph_mod.flat_module_index(paths)
    flat_set = set(flat.values())
    staged: dict[tuple[str, str], dict[str, str]] = {}
    groups: dict[str, list[tuple[str, str]]] = {}
    for source, editions in shipments.items():
        if source not in paths:
            raise ValueError(f"Missing Python shipment source: {source}")
        for edition, dest in editions.items():
            parent_s, _, base_s = dest.rpartition("/")
            group = (edition, parent_s)
            staged.setdefault(group, {})[base_s] = source
            groups.setdefault(source, []).append(group)

    base_ctx = hashlib.sha256("\n".join(names).encode("utf-8")).hexdigest()[:16]
    # All files in the same ordered set of edition directories see the same
    # siblings. Hash the merged mapping as before, once per group this run.
    contexts = {(): ({}, base_ctx)}
    sources: dict[str, dict[str, Any]] = {}
    active_keys: set[str] = set()
    folder_owners: dict[str, str | None] = {}
    hearth_root_str = str(hearth_root)
    for name in names:
        owner, role = _source_role_and_owner(
            name, owners, entrypoints, folders, folder_owners, flat_set, shipments, python_graph_mod.is_test,
        )
        group_key = tuple(groups.get(name, ()))
        if group_key not in contexts:
            siblings: dict[str, str] = {}
            for group in group_key:
                siblings.update(staged[group])
            sib_key = tuple(sorted(siblings.items()))
            ctx = hashlib.sha256((base_ctx + repr(sib_key)).encode("utf-8")).hexdigest()[:16]
            contexts[group_key] = siblings, ctx
        siblings, ctx = contexts[group_key]
        key = f"py_ref:{name}"
        active_keys.add(key)
        fpath = f"{hearth_root_str}/{name}"
        if cache:
            refs, size, digest = cache.lookup_file(key, fpath, ctx)
            raw = None
        else:
            raw, size, digest = read_and_hash(fpath)
            refs = None
        if refs is None:
            if raw is None:
                raw, size, digest = cache.read_and_hash(fpath)
            tree = ast.parse(raw.decode("utf-8"), filename=name)
            refs = python_graph_mod.references(tree, name, paths, siblings, flat)
            if cache:
                cache.put(key, size, digest, refs, ctx)
        sources[name] = {"owner": owner, "role": role, "references": list(refs)}

    if cache:
        cache.prune_prefix("py_ref:", active_keys)

    for test, targets in manifest.get("python_test_links", {}).items():
        if test not in sources or sources[test]["role"] != "test":
            raise ValueError(f"Unknown test association: {test}")
        for target in targets:
            if target not in sources or sources[target]["role"] == "test":
                raise ValueError(f"Invalid target for {test}: {target}")
            sources[test]["references"].append({"target": target, "kind": "declared"})
    return sources


def _extract_symbol_lines(raw: bytes, filename: str) -> dict[str, int]:
    """Extract top-level and class-level class/function line numbers for audit flows."""
    tree = ast.parse(raw.decode("utf-8"), filename=filename)
    table: dict[str, int] = {}
    counts: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            key = node.name
            counts[key] = counts.get(key, 0) + 1
            table[key] = node.lineno if counts[key] == 1 else -1
            if isinstance(node, ast.ClassDef):
                for child in node.body:
                    if isinstance(child, (ast.ClassDef, ast.FunctionDef)):
                        ckey = f"{node.name}.{child.name}"
                        counts[ckey] = counts.get(ckey, 0) + 1
                        table[ckey] = child.lineno if counts[ckey] == 1 else -1
    return table


def cached_audit_flows(
    hearth_root: Path,
    manifest: dict[str, Any],
    python_graph_mod: Any,
    cache: CacheStore | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Resolve reviewed workflow symbols using cached per-file symbol tables."""
    if cache is None or not cache.enabled:
        return python_graph_mod.audit_flows(hearth_root, manifest)

    sym_cache: dict[Path, dict[str, int]] = {}
    active_keys: set[str] = set()
    mod_index: dict[str, list[Path]] = {}
    for folder, files in source_directories(hearth_root, cache):
        parts = folder.relative_to(hearth_root).parts
        if not parts:
            keep = True
        elif len(parts) == 1:
            keep = parts[0] in ("packaging", "tests")
        elif len(parts) == 2:
            keep = parts[0] in ("src", "tests")
        else:
            keep = False
        if not keep:
            continue
        for fname in sorted(files):
            if fname.endswith(".py"):
                mod_index.setdefault(fname[:-3], []).append(folder / fname)

    def resolve_module(module: str, test: bool) -> Path | None:
        candidates = mod_index.get(module, [])
        if len(candidates) != 1 or python_graph_mod.is_test(candidates[0].relative_to(hearth_root)) != test:
            return None
        return candidates[0]

    def location(symbol: str, test: bool) -> dict[str, Any]:
        module, *parts = symbol.split(".")
        if not parts or not module.isidentifier() or len(parts) > 2:
            return python_graph_mod.audit_flows(
                hearth_root,
                {"audit_flows": {"_": [{"step": "_", "code": [symbol] if not test else [], "tests": [symbol] if test else []}]}},
            )
        path = resolve_module(module, test)
        if path is None:
            raise ValueError(f"Invalid audit flow reference: {symbol}")
        if path not in sym_cache:
            key = f"py_sym:{path.relative_to(hearth_root).as_posix()}"
            active_keys.add(key)
            table, size, digest = cache.lookup_file(key, path)
            if table is None:
                raw, size, digest = cache.read_and_hash(path)
                table = _extract_symbol_lines(raw, path.name)
                cache.put(key, size, digest, table)
            sym_cache[path] = table
        lineno = sym_cache[path].get(".".join(parts))
        if not lineno or lineno < 0:
            raise ValueError(f"Missing or ambiguous audit flow reference: {symbol}")
        return {"symbol": symbol, "file": path.relative_to(hearth_root).as_posix(), "line": lineno}

    flows = {
        name: [
            {"step": row["step"], "code": [location(s, False) for s in row["code"]], "tests": [location(s, True) for s in row["tests"]]}
            for row in rows
        ]
        for name, rows in manifest.get("audit_flows", {}).items()
    }
    cache.prune_prefix("py_sym:", active_keys)
    return flows


def cached_shipments(hearth_root: Path, python_shipments_fn: Any, cache: CacheStore) -> dict[str, Any]:
    """Cache ``python_shipments`` keyed by SHA-256 of its 7 inventory source files."""
    if not cache.enabled:
        return python_shipments_fn(hearth_root)
    names = ("guard.py", "portable.py", "build-setup.py", "recovery.py", "build-offline.py", "build-rescue.py", "shipping_manifest.json")
    hasher = hashlib.sha256()
    for name in names:
        _, dig = cache.hash_file(_resolve_py(hearth_root, name))
        hasher.update(f"{name}:{dig}\n".encode("ascii"))
    asm = hearth_root / "boot_rescue" / "rescue" / "assemble.sh"
    if asm.is_file():
        _, dig = cache.hash_file(asm)
        hasher.update(f"assemble.sh:{dig}\n".encode("ascii"))
    combined = hasher.hexdigest()
    cached = cache.get("shipments:all", len(names), combined)
    if cached is not None:
        return cached
    data = python_shipments_fn(hearth_root)
    cache.put("shipments:all", len(names), combined, data)
    return data


def cached_cli_and_prefs(hearth_root: Path, extract_fn: Any, cache: CacheStore) -> dict[str, Any]:
    """Cache CLI and preferences extraction keyed by SHA-256 of its 3 input files."""
    if not cache.enabled:
        return extract_fn(hearth_root)
    inputs = (
        hearth_root / "hearthav",
        hearth_root / "core" / "bins" / "hearth-ctl" / "src" / "main.rs",
        _resolve_py(hearth_root, "preferences_store.py"),
    )
    hasher = hashlib.sha256()
    for p in inputs:
        if p.is_file():
            _, dig = cache.hash_file(p)
            hasher.update(f"{p.name}:{dig}\n".encode("ascii"))
    combined = hasher.hexdigest()
    cached = cache.get("cli_prefs:all", len(inputs), combined)
    if cached is not None:
        return cached
    data = extract_fn(hearth_root)
    cache.put("cli_prefs:all", len(inputs), combined, data)
    return data


def build_all_outputs(
    manifest: dict[str, Any],
    py_mods: dict[str, dict[str, Any]],
    py_tests: list[str],
    py_doc_stats: dict[str, int],
    rust_items: dict[str, dict[str, Any]],
    rs_doc_stats: dict[str, int],
    trust: dict[str, Any],
    abi: dict[str, Any],
    mapping: dict[str, dict[str, str]],
    research_refs: list[dict[str, str]],
    size_summary: dict[str, Any],
    sources: dict[str, Any],
    flows: dict[str, Any],
    shipments: dict[str, Any],
    dep_summary: dict[str, Any],
    cli: dict[str, Any],
    health: dict[str, Any],
    render_mod: Any,
    python_graph_mod: Any,
    repo_root: Path,
    out_dir: Path,
) -> dict[str, str]:
    """Assemble all 7 deterministic generated documentation artifacts."""
    graph = {
        "schema_version": 1,
        "metrics": {
            "subsystems": len(manifest["subsystems"]),
            "python_modules": len(py_mods),
            "python_tests": len(py_tests),
            "python_docstrings": py_doc_stats,
            "rust_members": len(rust_items),
            "rust_docstrings": rs_doc_stats,
            "systemd_units": len(trust["units"]),
            "bpf_hooks": len(abi["bpf_hooks"]),
            "abi_static_asserts": len(abi["static_asserts"]),
        },
        "size_budgets": size_summary,
        "architecture_health": health,
        "subsystems": manifest["subsystems"],
        "python_modules": py_mods,
        "python_sources": sources,
        "python_dependency_summary": dep_summary,
        "audit_flows": flows,
        "python_shipments": shipments,
        "rust_workspace": rust_items,
        "trust_boundaries": trust,
        "abi_bpf_ipc": abi,
        "cli_and_prefs": cli,
        "research_refs": research_refs,
    }
    return {
        "ARCHITECTURE_INDEX.md": render_mod.render_architecture_index(
            manifest, py_mods, py_tests, py_doc_stats, rust_items, rs_doc_stats,
            trust, abi, mapping, research_refs, size_summary, repo_root, out_dir, health=health,
        ),
        "TRUST_BOUNDARIES.md": render_mod.render_trust_boundaries(trust, mapping, repo_root, out_dir),
        "ABI_IPC_BPF_LEDGER.md": render_mod.render_abi_ipc_bpf(abi, py_mods, mapping, repo_root, out_dir),
        "PYTHON_DEPENDENCIES.md": python_graph_mod.report(sources, py_mods, flows, dep_summary, render_mod.GENERATED_HEADER),
        "SUBSYSTEM_MAP.md": render_mod.render_subsystem_map(manifest, py_mods, rust_items, shipments, trust, repo_root, out_dir),
        "CLI_AND_POLICY_SURFACE.md": render_mod.render_cli_and_policy(cli, manifest, repo_root, out_dir),
        "codebase_graph.json": json.dumps(graph, indent=2, sort_keys=True) + "\n",
    }
