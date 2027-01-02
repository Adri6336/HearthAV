# SPDX-License-Identifier: GPL-2.0-only
"""Static Python source, test and import index. No imports from the product."""
from __future__ import annotations

import ast
from collections import deque
import os
from pathlib import Path
import re


def is_test(path: Path) -> bool:
    return (path.name in {"tests.py", "guest.py", "_paths.py"} or path.name.startswith("test_")
            or "tests" in path.parts or "vm" in path.parts)


def flat_module_index(paths):
    """Map flat installed module basenames to repo-relative source paths."""
    flat = {}
    for rel in sorted(paths):
        if not rel.endswith(".py"):
            continue
        parts = rel.split("/")
        if (len(parts) == 1
                or (len(parts) == 2 and parts[0] == "packaging")
                or (len(parts) == 3 and parts[0] == "src")):
            bname = parts[-1]
            if bname in flat:
                raise ValueError(f"Duplicate runtime/packaging module name: {flat[bname]} and {rel}")
            flat[bname] = rel
    return flat


def _source_directories(root: Path):
    """Standalone discovery for callers without the documentation tool's inventory."""
    root_str = str(root)
    for folder, dirs, files in os.walk(root):
        is_top = folder == root_str
        skip_target = is_top or os.path.isfile(os.path.join(folder, "Cargo.toml"))
        dirs[:] = [
            d for d in dirs
            if d != "__pycache__" and not (is_top and d == "docs") and not (skip_target and d == "target")
        ]
        yield Path(folder), files


def python_paths(root: Path, entrypoints, *, directories=None):
    """Discover files independently of ownership so new paths cannot disappear."""
    paths = set()
    if directories is None:
        directories = _source_directories(root)
    root_str = str(root)
    for directory, files in directories:
        dstr = str(directory)
        rel_dir = "" if dstr == root_str else dstr[len(root_str) + 1 :].replace(os.sep, "/")
        for name in files:
            if name.endswith(".py"):
                paths.add(f"{rel_dir}/{name}" if rel_dir else name)
                continue
            if "." in name[1:]:
                continue
            path = directory / name
            if not path.is_symlink() and path.is_file():
                rel = f"{rel_dir}/{name}" if rel_dir else name
                with path.open("rb") as stream:
                    first = stream.readline(256)
                if re.match(rb"^#!.*\bpython[0-9.]*(?:\s|$)", first):
                    if rel not in entrypoints:
                        raise ValueError(f"Declare Python entrypoint {rel} in docs/subsystems.json")
                    paths.add(rel)
    stale = set(entrypoints) - paths
    if stale:
        raise ValueError(f"Missing Python entrypoints: {sorted(stale)}")
    return sorted(paths)


def import_context(node, parents):
    """Group sites by syntax. A deferred import can also be conditional."""
    context = "module"
    while node in parents:
        child, node = node, parents[node]
        if (isinstance(node, ast.If) and child in node.body
                and ast.unparse(node.test) in {"TYPE_CHECKING", "typing.TYPE_CHECKING"}):
            return "type"
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            context = "deferred"
        elif isinstance(node, (ast.If, ast.Try)) and context == "module":
            context = "conditional"
    return context


def imported_paths(node, folder, paths, staged, flat=None):
    """Resolve explicit relatives, sibling scripts, and module/package imports."""
    def lookup(name):
        if not name:
            return
        stem = name.replace(".", "/")
        is_rel = bool(getattr(node, "level", 0))
        for prefix in (folder,) if is_rel else (folder, Path(".")):
            for suffix in (".py", "/__init__.py"):
                candidate = (prefix / (stem + suffix)).as_posix()
                if candidate in paths:
                    return candidate
        if stem + ".py" in staged:
            return staged[stem + ".py"]
        if not is_rel and flat:
            return flat.get(stem + ".py")
        return None

    if isinstance(node, ast.Import):
        for alias in node.names:
            yield lookup(alias.name)
        return

    module = node.module or ""
    if node.level:
        for _ in range(node.level - 1):
            folder = folder.parent
    yield lookup(module)
    for alias in node.names:
        yield lookup(f"{module}.{alias.name}" if module else alias.name)


def _call_name(func):
    """Avoid reconstructing source for direct calls. Keep the legacy suffix test for other forms."""
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        return func.value.id + "." + func.attr
    return ast.unparse(func)


def launched_script(call, paths, folder=Path("."), flat=None):
    """Identify literal script operands only, never an arbitrary string in a test."""
    if not call.args:
        return
    name = _call_name(call.func)
    if name in {"runpy.run_path", "run_path"}:
        kind, operand = "runpy", call.args[0]
    elif name.endswith("spec_from_file_location") and len(call.args) > 1:
        kind, operand = "loader", call.args[1]
    elif name in {"subprocess.run", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call"}:
        command = call.args[0]
        if not isinstance(command, (ast.Tuple, ast.List)):
            return
        kind = "subprocess"
        for part in command.elts:
            if isinstance(part, ast.Constant) and str(part.value).startswith("-"):
                continue
            if ast.unparse(part) in {"sys.executable", "PYTHON"}:
                continue
            operand = part
            break
        else:
            return
    else:
        return
    if isinstance(operand, ast.Call) and isinstance(operand.func, ast.Name) and operand.func.id in {"str", "source_path"} and operand.args:
        operand = operand.args[0]
    if isinstance(operand, ast.Call) and (
        (isinstance(operand.func, ast.Name) and operand.func.id == "source_path")
        or (isinstance(operand.func, ast.Attribute) and operand.func.attr == "source_path")
    ) and operand.args:
        operand = operand.args[0]
    if isinstance(operand, ast.Call) and isinstance(operand.func, ast.Attribute) and operand.func.attr == "with_name" and operand.args:
        operand = operand.args[0]
    parts = []
    while isinstance(operand, ast.BinOp) and isinstance(operand.op, ast.Div):
        if not isinstance(operand.right, ast.Constant):
            return
        parts.insert(0, str(operand.right.value))
        operand = operand.left
    if isinstance(operand, ast.Constant):
        parts.insert(0, str(operand.value))
    target = Path(*parts).as_posix()
    if target in paths:
        return target, kind
    if folder != Path("."):
        sibling = (folder / target).as_posix()
        if sibling in paths:
            return sibling, kind
    if flat and target in flat:
        return flat[target], kind


def _is_importer(expr, aliases):
    """Match the supported simple names, one-level attributes and literal getattr calls."""
    il_mods, bi_mods, dyn_fns = aliases
    if isinstance(expr, ast.Name):
        return expr.id in dyn_fns
    if isinstance(expr, ast.Attribute):
        return (expr.attr == "import_module" and isinstance(expr.value, ast.Name)
                and expr.value.id in il_mods)
    return (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
            and expr.func.id == "getattr" and len(expr.args) >= 2
            and isinstance(expr.args[0], ast.Name) and expr.args[0].id in bi_mods
            and isinstance(expr.args[1], ast.Constant) and expr.args[1].value == "__import__")


def _collect_dynamic_aliases(sites):
    """Track simple local aliases of ``importlib``, ``import_module``, ``builtins``, and ``__import__``."""
    il_mods = {"importlib"}
    bi_mods = {"__builtins__", "builtins"}
    dyn_fns = {"__import__"}
    for node in sites:
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                if alias.name == "importlib":
                    il_mods.add(local)
                elif alias.name == "builtins":
                    bi_mods.add(local)
        elif isinstance(node, ast.ImportFrom) and node.module == "importlib":
            for alias in node.names:
                if alias.name == "import_module":
                    dyn_fns.add(alias.asname or alias.name)
    # Propagate simple variable aliases: `im = importlib.import_module` / `im = __import__`.
    aliases = il_mods, bi_mods, dyn_fns
    for node in sites:
        if isinstance(node, ast.Assign) and _is_importer(node.value, aliases):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    dyn_fns.add(tgt.id)
    return aliases


def _resolve_mod_literal(mod_name, paths, folder=Path("."), flat=None):
    stem = mod_name.replace(".", "/")
    for cand in (f"{stem}.py", (folder / f"{stem}.py").as_posix()):
        if cand in paths:
            return cand
    if flat and f"{stem}.py" in flat:
        return flat[f"{stem}.py"]
    if flat and Path(stem).name + ".py" in flat:
        return flat[Path(stem).name + ".py"]
    return None


def _dynamic_import_targets(call, paths, folder=Path("."), flat=None, aliases=None):
    """Resolve literal dynamic imports incl. aliases, ``getattr(..., '__import__')``, and ``exec``/``eval``."""
    if not call.args:
        return []
    if aliases is None:
        aliases = {"importlib"}, {"__builtins__", "builtins"}, {"__import__"}
    arg = call.args[0]

    if _is_importer(call.func, aliases):
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            res = _resolve_mod_literal(arg.value, paths, folder, flat)
            return [(res, "dynamic")] if res else []
        return []

    # exec("import foo") / eval("__import__('foo')")
    name = _call_name(call.func)
    if name in {"exec", "eval"} and isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        try:
            inner = ast.parse(arg.value)
        except SyntaxError:
            return []
        found = []
        sites, _ = _reference_sites(inner)
        sub_aliases = _collect_dynamic_aliases(sites)
        for node in sites:
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for tgt in set(imported_paths(node, folder, paths, {}, flat)) - {None}:
                    found.append((tgt, "dynamic"))
            elif isinstance(node, ast.Call) and node is not call:
                found.extend(_dynamic_import_targets(node, paths, folder, flat, sub_aliases))
        return found

    if name in {"runpy.run_path", "run_path"} or name.endswith("spec_from_file_location"):
        launch = launched_script(call, paths, folder, flat)
        if launch:
            return [(launch[0], launch[1])]
    return []


def _reference_sites(tree):
    """Keep ast.walk's breadth-first tie order for assignments and same-line references."""
    sites, parents = [], {}
    pending = deque([tree])
    while pending:
        node = pending.popleft()
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.Assign, ast.Call)):
            sites.append(node)
        for child in ast.iter_child_nodes(node):
            if not child._fields or isinstance(child, (ast.Name, ast.Constant, ast.alias)):
                continue
            parents[child] = node
            pending.append(child)
    return sites, parents


def references(tree, source, paths, staged, flat=None):
    sites, parents = _reference_sites(tree)
    src_path = Path(source)
    is_t = is_test(src_path)
    aliases = _collect_dynamic_aliases(sites) if not is_t else None
    result = []
    for node in sites:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            kind = import_context(node, parents)
            for target in sorted(set(imported_paths(node, src_path.parent, paths, staged, flat)) - {None, source}):
                result.append({"target": target, "kind": kind, "line": node.lineno})
        elif isinstance(node, ast.Call):
            if is_t:
                launch = launched_script(node, paths, src_path.parent, flat)
                if launch:
                    result.append({"target": launch[0], "kind": launch[1], "line": node.lineno})
            else:
                for tgt, kind in _dynamic_import_targets(node, paths, src_path.parent, flat, aliases):
                    if tgt != source:
                        result.append({"target": tgt, "kind": kind, "line": node.lineno})
    return sorted(result, key=lambda ref: ref["line"])


def source_index(root, manifest, shipments):
    owners, folders, entrypoints = {}, {}, {}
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

    sources = {}
    names = python_paths(root, entrypoints)
    paths = set(names)
    flat = flat_module_index(paths)
    flat_set = set(flat.values())
    # Rescue flattens the scanner and offline_boot sources into one directory.
    staged = {}
    for source, editions in shipments.items():
        if source not in paths:
            raise ValueError(f"Missing Python shipment source: {source}")
        for edition, dest in editions.items():
            staged.setdefault((edition, Path(dest).parent), {})[Path(dest).name] = source
    for name in names:
        path = Path(name)
        owner = (owners.get(path.name) if name in flat_set else owners.get(name)) or entrypoints.get(name)
        if not owner:
            owner = next((folders[p.as_posix()] for p in path.parents if p.as_posix() in folders), None)
        if is_test(path):
            role = "test"
        elif not owner:
            raise ValueError(f"Unclassified Python source: HearthAV/{name} — update docs/subsystems.json")
        elif name in entrypoints:
            role = "entrypoint"
        elif path.name.startswith("build-") or "sound_design" in path.parts:
            role = "build"
        elif name in shipments:
            role = "runtime"
        elif owner == "build_release_qa":
            role = "build"
        else:
            role = "other"
        tree = ast.parse((root / name).read_text(encoding="utf-8"), filename=name)
        siblings = {}
        for edition, dest in shipments.get(name, {}).items():
            siblings.update(staged[edition, Path(dest).parent])
        sources[name] = {"owner": owner, "role": role, "references": references(tree, name, paths, siblings, flat)}

    for test, targets in manifest.get("python_test_links", {}).items():
        if test not in sources or sources[test]["role"] != "test":
            raise ValueError(f"Unknown test association: {test}")
        for target in targets:
            if target not in sources or sources[target]["role"] == "test":
                raise ValueError(f"Invalid target for {test}: {target}")
            sources[test]["references"].append({"target": target, "kind": "declared"})
    return sources


def reachable(edges, start):
    seen, pending = {start}, [start]
    while pending:
        for target in edges[pending.pop()] - seen:
            seen.add(target)
            pending.append(target)
    return seen


def cycles(edges):
    """Mutually reachable groups for this small local graph."""
    paths = {name: reachable(edges, name) for name in edges}
    groups = {tuple(sorted(d for d in deps if name in paths[d])) for name, deps in paths.items()}
    return [list(group) for group in sorted(groups, key=lambda g: (-len(g), g)) if len(group) > 1]


def root_edges(modules):
    return {name: set(info["imports"]) for name, info in modules.items()}


def audit_dependencies(sources, manifest):
    """Reject unreviewed runtime cycles and transitive violations of isolation."""
    runtime = {p for p, info in sources.items() if info["role"] not in {"test", "build"}}
    edges = {p: set() for p in runtime}
    eager = {p: set() for p in runtime}
    names = {p: os.path.basename(p) for p in runtime}
    for path in sorted(runtime):
        pname = names[path]
        for ref in sources[path]["references"]:
            target = ref["target"]
            tname = os.path.basename(target)
            if pname == "guard.py" or (pname in {"scan_preflight.py", "gate_eligibility.py"} and tname != "guard.py"):
                raise ValueError(f"{path}:{ref['line']}: forbidden local import {target}")
            if ref["kind"] == "type":
                continue
            if target not in runtime:
                raise ValueError(f"{path}:{ref['line']}: runtime imports build or test code {target}")
            edges[path].add(target)
            if ref["kind"] not in {"deferred", "dynamic", "runpy", "loader"}:
                eager[path].add(target)

    # Enforce one-way ratchet on dynamic runtime imports (importlib/runpy/spec_from_file_location).
    actual_dyn = {
        (path, ref["target"])
        for path in sorted(runtime)
        for ref in sources[path]["references"]
        if ref["kind"] in {"dynamic", "runpy", "loader"}
    }
    reviewed_dyn = {
        (p, q)
        for p, targets in manifest.get("reviewed_dynamic_imports", {}).items()
        for q in targets
    }
    if "reviewed_dynamic_imports" in manifest and actual_dyn != reviewed_dyn:
        raise ValueError(
            f"Dynamic runtime imports changed. New: {sorted(actual_dyn - reviewed_dyn)}. "
            f"Stale: {sorted(reviewed_dyn - actual_dyn)}. Review docs/subsystems.json."
        )

    scanning = {p for p in runtime if sources[p]["owner"] == "scanning_engines"}
    forbidden_by_name = {
        "notify.py": (True, {"scanner.py", "decisions.py", "response.py", "preferences.py", "preferences_store.py"}),
        "scanner.py": (False, {"voices.py", "events.py", "response.py"}),
        "audit_mcp.py": (False, {"investigation.py"}),
        "audit_records.py": (False, {"audit.py", "investigation.py"}),
        "desktop_status.py": (False, {"desktop.py", "events.py", "response.py", "vault.py", "preferences.py", "preferences_store.py"}),
        "intake_policy.py": (False, {"intake.py", "vault.py"}),
        "preferences_store.py": (False, {"preferences.py", "bash_inspector.py", "hearth_immune.py"}),
        "hearthshell_url_policy.py": (False, {"hearthshell_provenance.py", "hearthshell_translate.py", "hearthshell_binary_explain.py"}),
    }
    for start_name, (deny_scanning, denied_names) in forbidden_by_name.items():
        starts = [p for p in edges if names[p] == start_name]
        denied = {p for p in runtime if names[p] in denied_names} | (scanning if deny_scanning else set())
        for start in starts:
            violations = reachable(edges, start) & denied
            if violations:
                raise ValueError(f"{start} can reach forbidden dependencies: {sorted(violations)}")

    if immediate := cycles(eager):
        raise ValueError(f"Module-level import cycle: {immediate}")
    groups = cycles(edges)
    # Check individual edges so a second cycle within an existing group also needs review.
    actual = {(p, q) for group in groups for p in group for q in edges[p].intersection(group)}
    reviewed = {(p, q) for p, targets in manifest.get("reviewed_cyclic_imports", {}).items() for q in targets}
    if actual != reviewed:
        raise ValueError(f"Cyclic imports changed. New: {sorted(actual - reviewed)}. "
                         f"Stale: {sorted(reviewed - actual)}. Review docs/subsystems.json.")
    return groups


def dependency_summary(modules, runtime_groups):
    edges = root_edges(modules)
    return {
        "root_import_pairs": sum(map(len, edges.values())),
        "root_cycles": cycles(edges),
        "scanner_reachable_root_modules": sorted(reachable(edges, "scanner") - {"scanner"}),
        "runtime_cycles": runtime_groups,
    }


def audit_flows(root, manifest):
    """Resolve reviewed workflow symbols to live code and tests, rejecting stale links."""
    trees = {}

    def resolve_module(module, test):
        fname = module + ".py"
        candidates = []
        for cand in (root / fname, root / "packaging" / fname, root / "tests" / fname):
            if cand.is_file():
                candidates.append(cand)
        for parent_name in ("src", "tests"):
            parent = root / parent_name
            if parent.is_dir():
                for sub in sorted(parent.iterdir()):
                    if sub.is_dir():
                        cand = sub / fname
                        if cand.is_file():
                            candidates.append(cand)
        if len(candidates) != 1 or is_test(candidates[0].relative_to(root)) != test:
            return None
        return candidates[0]

    def location(symbol, test):
        module, *parts = symbol.split(".")
        if not parts or not module.isidentifier():
            raise ValueError(f"Invalid audit flow reference: {symbol}")
        path = resolve_module(module, test)
        if path is None:
            raise ValueError(f"Invalid audit flow reference: {symbol}")
        if path not in trees:
            trees[path] = ast.parse(path.read_text(encoding="utf-8"), filename=path.name)
        node = trees[path]
        for part in parts:
            nodes = [child for child in node.body if isinstance(child, (ast.ClassDef, ast.FunctionDef))
                     and child.name == part]
            if len(nodes) != 1:
                raise ValueError(f"Missing or ambiguous audit flow reference: {symbol}")
            node = nodes[0]
        return {"symbol": symbol, "file": path.relative_to(root).as_posix(), "line": node.lineno}

    return {name: [{"step": row["step"], "code": [location(s, False) for s in row["code"]],
                   "tests": [location(s, True) for s in row["tests"]]} for row in rows]
            for name, rows in manifest.get("audit_flows", {}).items()}


def report(sources, modules, flows, summary, header):
    sites = {name: {} for name in sources}
    tests = {name: {} for name in sources}
    for name, info in sources.items():
        for ref in info["references"]:
            table = tests if info["role"] == "test" else sites
            table[ref["target"]].setdefault(name, ref)

    def links(callers):
        result = []
        for path, ref in callers.items():
            anchor = f"#L{ref['line']}" if "line" in ref else ""
            result.append(f"[`{path}`](../../{path}{anchor})")
        return ", ".join(result) or "—"

    lines = [
        header, "# Python change impact", "",
        "## Root modules", "",
        f"{len(modules)} non-test root Python modules with {summary['root_import_pairs']} distinct local import pairs. "
        "Groups include conditional, deferred and type-only sites. They describe static reachability, "
        "which can differ from startup imports.", "",
    ]
    if summary["root_cycles"]:
        for group in summary["root_cycles"]:
            lines.append(f"- **{len(group)} modules** · " + ", ".join(f"`{name}`" for name in group))
    else:
        lines.append("- None (0 static root cycles).")
    dependencies = summary["scanner_reachable_root_modules"]
    lines += [
        "", f"**Scanner** reaches {len(dependencies)} other root modules including deferred imports. "
        + ", ".join(f"`{name}`" for name in dependencies) + ".",
        "", "## Runtime import cycles", "",
        "This check includes entrypoints and nested sources. It excludes tests, build tools and type-only "
        "imports. No cycle exists among module-level imports, including conditional ones. "
        "Every cyclic import involving deferred code is reviewed in [subsystems.json](../subsystems.json).", "",
    ]
    if summary["runtime_cycles"]:
        for group in summary["runtime_cycles"]:
            lines.append("- " + ", ".join(f"[`{p}`](../../{p})" for p in group))
    else:
        lines.append("- None (0 runtime import cycles).")
    for name, rows in flows.items():
        lines += ["", f"## {name}", "", "Reviewed sequence with checked symbol links. "
                  "Test names can be run with `python3 -B -m unittest discover -s HearthAV/tests -p 'test*.py'`.", "",
                  "| Decision | Code | Tests |", "| --- | --- | --- |"]
        for row in rows:
            cells = [", ".join(f"[`{s['symbol']}`](../../{s['file']}#L{s['line']})" for s in row[key])
                     for key in ("code", "tests")]
            lines.append(f"| {row['step']} | {cells[0]} | {cells[1]} |")
    lines += [
        "", "## All indexed Python sources", "",
        "Links lead to the first reference in each file. Test references include direct imports, recognized "
        "script launches and [declared associations](../subsystems.json). These links do not measure test coverage. "
        "See `python_sources` in [the graph](codebase_graph.json) for individual lines and contexts, "
        "and [the shipment table](SUBSYSTEM_MAP.md#python-payloads-and-service-entrypoints) for installed paths.",
        "", "| Source | Owner | Role | Imported by | Tests |", "| --- | --- | --- | --- | --- |",
    ]
    for name, info in sources.items():
        if info["role"] != "test":
            lines.append(f"| [`{name}`](../../{name}) | `{info['owner']}` | {info['role']} "
                         f"| {links(sites[name])} | {links(tests[name])} |")
    return "\n".join(lines) + "\n"
