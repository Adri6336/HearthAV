# SPDX-License-Identifier: GPL-2.0-only
"""Static Python AST extractor with exact Campbell (2018) Cognitive Complexity.

Preserves every field produced by the historical ``gen_docs.py`` extractor while
adding iterative (RecursionError-proof) Campbell CogC, McCabe cyclomatic
complexity, nesting depth, and parameter-count telemetry. Integrates with
:class:`cache_store.CacheStore` to avoid re-parsing unchanged files.
"""
from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path
import re
from typing import Any

from .cache_store import CacheStore, read_and_hash

_SO_RE = re.compile(r"""['"]([A-Za-z0-9_./-]+\.so(?:\.\d+)*)['"]""")
_SOCK_RE = re.compile(r"""['"](/run/[A-Za-z0-9_./-]+|/var/lib/[A-Za-z0-9_./-]+)['"]""")
_MAX_PARSE_DEPTH_FALLBACK = 64


def _count_lines_bytes(data: bytes) -> int:
    return 0 if not data else data.count(b"\n") + (0 if data.endswith(b"\n") else 1)


def _first_line(text: str | None) -> str:
    if not text:
        return "(no docstring)"
    return next((s.replace("|", "\\|") for line in text.splitlines() if (s := line.strip())), "(no docstring)")


def _resolve_py(hearth_root: Path, name: str) -> Path:
    for cand in (hearth_root / name, hearth_root / "packaging" / name):
        if cand.is_file():
            return cand
    src_dir = hearth_root / "src"
    if src_dir.is_dir():
        for sub in sorted(src_dir.iterdir()):
            if sub.is_dir() and (sub / name).is_file():
                return sub / name
    return hearth_root / name


_TRY_TYPES = (ast.Try, ast.TryStar) if hasattr(ast, "TryStar") else (ast.Try,)
_MATCH_TYPE = getattr(ast, "Match", None)
_MATCH_AS_TYPE = getattr(ast, "MatchAs", None)


def _is_wildcard_case(case_node: ast.AST) -> bool:
    pat = getattr(case_node, "pattern", None)
    return (
        _MATCH_AS_TYPE is not None
        and isinstance(pat, _MATCH_AS_TYPE)
        and pat.pattern is None
        and pat.name is None
        and getattr(case_node, "guard", None) is None
    )


_BRANCHES = (ast.If, ast.While, ast.For, ast.AsyncFor, ast.ExceptHandler, ast.With, ast.AsyncWith, ast.IfExp)
_EXPR_LEAVES = (ast.Name, ast.Constant)


def cyclomatic(fn_node: ast.AST) -> int:
    """Compute iterative McCabe cyclomatic complexity for a function AST node."""
    cc = 1
    stack: list[ast.AST] = [fn_node]
    while stack:
        n = stack.pop()
        if not n._fields or isinstance(n, _EXPR_LEAVES):
            continue
        if isinstance(n, _BRANCHES):
            cc += 1
        elif _MATCH_TYPE is not None and isinstance(n, _MATCH_TYPE):
            for case in n.cases:
                if not _is_wildcard_case(case):
                    cc += 1
                if case.guard is not None:
                    cc += 1
        elif isinstance(n, ast.BoolOp):
            cc += len(n.values) - 1
        elif isinstance(n, ast.comprehension):
            cc += 1 + len(n.ifs)
        stack.extend(ast.iter_child_nodes(n))
    return cc


def cognitive_and_nesting(fn_node: ast.AST) -> tuple[int, int]:
    """Exact iterative Campbell (2018) Cognitive Complexity with elif hybrid rule."""
    body = getattr(fn_node, "body", None)
    if not body:
        return 0, 0
    score = 0
    best_nest = 0
    # Work stack items: (kind, node, depth) where kind is 'stmt' or 'expr'.
    stack: list[tuple[str, ast.AST, int]] = [("stmt", s, 0) for s in reversed(body)]

    while stack:
        kind, node, depth = stack.pop()
        if kind == "expr":
            # Operators, contexts, names and constants cannot contain decisions.
            if not node._fields or isinstance(node, _EXPR_LEAVES):
                continue
            if isinstance(node, ast.IfExp):
                score += 1 + depth
                if depth + 1 > best_nest:
                    best_nest = depth + 1
                stack.append(("expr", node.orelse, depth + 1))
                stack.append(("expr", node.body, depth + 1))
                stack.append(("expr", node.test, depth))
            elif isinstance(node, ast.BoolOp):
                score += 1
                for v in reversed(node.values):
                    stack.append(("expr", v, depth))
            elif isinstance(node, ast.Lambda):
                stack.append(("expr", node.body, depth + 1))
            elif isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
                inner_depth = depth + len(node.generators)
                if isinstance(node, ast.DictComp):
                    stack.append(("expr", node.value, inner_depth))
                    stack.append(("expr", node.key, inner_depth))
                else:
                    stack.append(("expr", node.elt, inner_depth))
                for idx in range(len(node.generators) - 1, -1, -1):
                    gen = node.generators[idx]
                    gen_depth = depth + idx
                    score += 1 + gen_depth
                    if gen_depth + 1 > best_nest:
                        best_nest = gen_depth + 1
                    for ifc in reversed(gen.ifs):
                        score += 1
                        stack.append(("expr", ifc, gen_depth + 1))
                    stack.append(("expr", gen.iter, gen_depth + 1))
            else:
                for c in reversed(list(ast.iter_child_nodes(node))):
                    stack.append(("expr", c, depth))
            continue

        # Statement handling matching exp2_cognitive_goodhart_polyglot.py + Python 3.10 match/case.
        if isinstance(node, ast.If):
            score += 1 + depth
            if depth + 1 > best_nest:
                best_nest = depth + 1
            pending: list[tuple[str, ast.AST, int]] = [("expr", node.test, depth)]
            for s in node.body:
                pending.append(("stmt", s, depth + 1))
            orelse = node.orelse
            while len(orelse) == 1 and isinstance(orelse[0], ast.If):
                elif_node = orelse[0]
                score += 1
                pending.append(("expr", elif_node.test, depth))
                for s in elif_node.body:
                    pending.append(("stmt", s, depth + 1))
                orelse = elif_node.orelse
            if orelse:
                score += 1
                for s in orelse:
                    pending.append(("stmt", s, depth + 1))
            stack.extend(reversed(pending))
        elif _MATCH_TYPE is not None and isinstance(node, _MATCH_TYPE):
            score += 1 + depth
            if depth + 1 > best_nest:
                best_nest = depth + 1
            pending = [("expr", node.subject, depth)]
            for case in node.cases:
                if case.guard is not None:
                    score += 1
                    pending.append(("expr", case.guard, depth + 1))
                for s in case.body:
                    pending.append(("stmt", s, depth + 1))
            stack.extend(reversed(pending))
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            score += 1 + depth
            if depth + 1 > best_nest:
                best_nest = depth + 1
            if node.orelse:
                score += 1
                for s in reversed(node.orelse):
                    stack.append(("stmt", s, depth + 1))
            for s in reversed(node.body):
                stack.append(("stmt", s, depth + 1))
        elif isinstance(node, _TRY_TYPES):
            for s in reversed(node.finalbody):
                stack.append(("stmt", s, depth))
            for s in reversed(node.orelse):
                stack.append(("stmt", s, depth))
            for h in reversed(node.handlers):
                score += 1 + depth
                if depth + 1 > best_nest:
                    best_nest = depth + 1
                for s in reversed(h.body):
                    stack.append(("stmt", s, depth + 1))
            for s in reversed(node.body):
                stack.append(("stmt", s, depth))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for s in reversed(node.body):
                stack.append(("stmt", s, depth))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for s in reversed(node.body):
                stack.append(("stmt", s, depth + 1))
        elif isinstance(node, ast.ClassDef):
            for s in reversed(node.body):
                stack.append(("stmt", s, depth))
        else:
            for c in reversed(list(ast.iter_child_nodes(node))):
                if isinstance(c, ast.expr):
                    stack.append(("expr", c, depth))

    return score, best_nest


def _param_count(fn_node: ast.FunctionDef | ast.AsyncFunctionDef, in_class: bool) -> int:
    """Count declared formal parameters (incl. *args/**kwargs), excluding leading self/cls."""
    pos = list(fn_node.args.posonlyargs) + list(fn_node.args.args)
    count = (
        len(pos)
        + len(fn_node.args.kwonlyargs)
        + int(fn_node.args.vararg is not None)
        + int(fn_node.args.kwarg is not None)
    )
    if in_class and pos and pos[0].arg in {"self", "cls"}:
        count -= 1
    return max(0, count)


_PARENT_TRACKED = (ast.Call, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
_LEAF_SKIP = (ast.Name, ast.Constant, ast.Load, ast.Store, ast.Del, ast.And, ast.Or)


def _walk_with_parents(tree: ast.AST) -> tuple[list[ast.AST], dict[ast.AST, ast.AST]]:
    """Iteratively traverse an AST and track parents for calls and function defs only."""
    nodes: list[ast.AST] = []
    parents: dict[ast.AST, ast.AST] = {}
    stack: list[ast.AST] = [tree]
    iter_children = ast.iter_child_nodes
    while stack:
        cur = stack.pop()
        if isinstance(cur, _LEAF_SKIP):
            continue
        nodes.append(cur)
        for child in iter_children(cur):
            if isinstance(child, _LEAF_SKIP):
                continue
            if isinstance(child, _PARENT_TRACKED):
                parents[child] = cur
            stack.append(child)
    return nodes, parents


def _is_cdll_preload_or_return_only(
    call: ast.Call, parents: dict[ast.AST, ast.AST], all_nodes: list[ast.AST],
) -> bool:
    """Return True if *call* is a bare RTLD_GLOBAL preload or a pure handle-returning load."""
    parent = parents.get(call)
    if isinstance(parent, ast.Expr):
        return any(
            kw.arg == "mode" and ast.unparse(kw.value) == "ctypes.RTLD_GLOBAL"
            for kw in call.keywords
        )
    if isinstance(parent, ast.Assign) and len(parent.targets) == 1 and isinstance(parent.targets[0], ast.Name):
        handle_name = parent.targets[0].id
        return not any(
            isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == handle_name
            for n in all_nodes
        )
    return False


def _compute_ffi_mode(
    uses_ctypes: bool,
    ctypes_from_import: bool,
    ffi_writes: set[str],
    cdll_calls: list[ast.Call],
    ctypes_attrs: set[str],
    parents: dict[ast.AST, ast.AST],
    all_nodes: list[ast.AST],
) -> tuple[bool, str]:
    """Classify Python ctypes FFI typing mode (typed / preload-only / check / none)."""
    has_typed_ffi = uses_ctypes and {"argtypes", "restype"} <= ffi_writes
    preload_only = (
        uses_ctypes
        and not has_typed_ffi
        and not ctypes_from_import
        and bool(cdll_calls)
        and ctypes_attrs <= {"CDLL", "RTLD_GLOBAL"}
        and all(_is_cdll_preload_or_return_only(call, parents, all_nodes) for call in cdll_calls)
    )
    mode = "typed" if has_typed_ffi else ("preload-only" if preload_only else ("check" if uses_ctypes else "none"))
    return has_typed_ffi, mode


def _fallback_metrics(raw: bytes, error_kind: str) -> dict[str, Any]:
    """Return safe bounded metrics when a file is unparseable or hits parser limits."""
    return {
        "loc": _count_lines_bytes(raw),
        "summary": f"(parse fallback: {error_kind})",
        "has_doc": False,
        "uses_ctypes": False,
        "so_targets": [],
        "has_typed_ffi": False,
        "ffi_mode": "none",
        "uses_subprocess": False,
        "runtime_paths": [],
        "public_functions": 0,
        "pub_fn_doc": 0,
        "public_classes": 0,
        "pub_cls_doc": 0,
        "long_functions": [],
        "function_count": 0,
        "total_cc": 0,
        "total_cog_c": 0,
        "max_cog_c": 0,
        "max_nesting": 0,
        "high_cog_fns": [],
        "deep_nest_fns": [],
        "high_param_fns": [],
        "parse_error": error_kind,
    }


def _qualname(node: ast.FunctionDef | ast.AsyncFunctionDef, parents: dict[ast.AST, ast.AST]) -> str:
    """Build dotted qualname (e.g. ``Class.method``) from tracked AST parent links."""
    parts = [node.name]
    cur: ast.AST | None = parents.get(node)
    while cur is not None:
        if isinstance(cur, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            parts.append(cur.name)
        cur = parents.get(cur)
    return ".".join(reversed(parts))


def _collect_fn_metrics(
    nodes: list[ast.AST],
    parents: dict[ast.AST, ast.AST],
) -> dict[str, Any]:
    """Accumulate per-function complexity, span, nesting, and docstring metrics."""
    pub_fns = pub_fn_doc = pub_cls = pub_cls_doc = 0
    fn_count = total_cc = total_cog = max_cog = max_nest = 0
    long_fns: list[dict[str, Any]] = []
    high_cog_fns: list[dict[str, Any]] = []
    deep_nest_fns: list[dict[str, Any]] = []
    high_param_fns: list[dict[str, Any]] = []
    qname_counts: dict[str, int] = {}
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            q = _qualname(node, parents)
            qname_counts[q] = qname_counts.get(q, 0) + 1
    for node in nodes:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            end_line = getattr(node, "end_lineno", None) or node.lineno
            span = end_line - node.lineno + 1
            base_qname = _qualname(node, parents)
            qname = f"{base_qname}#{node.lineno}" if qname_counts.get(base_qname, 0) > 1 else base_qname
            fn_count += 1
            cc = cyclomatic(node)
            cog, nest = cognitive_and_nesting(node)
            total_cc += cc
            total_cog += cog
            max_cog = max(max_cog, cog)
            max_nest = max(max_nest, nest)
            if span >= 300:
                long_fns.append({"name": node.name, "qualname": qname, "line": node.lineno, "end_line": end_line, "loc": span})
            if cog > 50:
                high_cog_fns.append({
                    "name": node.name, "qualname": qname, "line": node.lineno, "end_line": end_line,
                    "loc": span, "cog_c": cog, "cc": cc, "max_nesting": nest,
                })
            if nest >= 5:
                deep_nest_fns.append({"name": node.name, "qualname": qname, "line": node.lineno, "end_line": end_line, "max_nesting": nest})
            pcount = _param_count(node, isinstance(parents.get(node), ast.ClassDef))
            if pcount > 7:
                high_param_fns.append({"name": node.name, "qualname": qname, "line": node.lineno, "params": pcount})
            if not node.name.startswith("_"):
                pub_fns += 1
                pub_fn_doc += int(bool(ast.get_docstring(node)))
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            pub_cls += 1
            pub_cls_doc += int(bool(ast.get_docstring(node)))
    return {
        "public_functions": pub_fns, "pub_fn_doc": pub_fn_doc,
        "public_classes": pub_cls, "pub_cls_doc": pub_cls_doc,
        "long_functions": sorted(long_fns, key=lambda item: (-item["loc"], item["line"])),
        "function_count": fn_count, "total_cc": total_cc, "total_cog_c": total_cog,
        "max_cog_c": max_cog, "max_nesting": max_nest,
        "high_cog_fns": sorted(high_cog_fns, key=lambda item: (-item["cog_c"], item["line"])),
        "deep_nest_fns": sorted(deep_nest_fns, key=lambda item: (-item["max_nesting"], item["line"])),
        "high_param_fns": sorted(high_param_fns, key=lambda item: (-item["params"], item["line"])),
    }


def analyze_python_source(src: str, filename: str = "<snippet>", raw_bytes: bytes | None = None) -> dict[str, Any]:
    """Extract historical gen_docs fields and HearthScale v1 cognitive metrics for one Python source."""
    raw = raw_bytes if raw_bytes is not None else src.encode("utf-8", errors="replace")
    try:
        tree = ast.parse(src, filename=filename)
    except (SyntaxError, RecursionError, MemoryError, ValueError) as exc:
        return _fallback_metrics(raw, type(exc).__name__)

    doc = ast.get_docstring(tree)
    nodes, parents = _walk_with_parents(tree)
    uses_ctypes = ctypes_from_import = uses_subprocess = False
    ffi_writes: set[str] = set()
    cdll_args: list[ast.AST] = []
    cdll_calls: list[ast.Call] = []
    ctypes_attrs: set[str] = set()

    for node in nodes:
        if isinstance(node, ast.Import):
            for alias in node.names:
                base = alias.name.split(".")[0]
                uses_ctypes = uses_ctypes or base == "ctypes"
                uses_subprocess = uses_subprocess or base == "subprocess"
        elif isinstance(node, ast.ImportFrom) and node.module:
            base = node.module.split(".")[0]
            if base == "ctypes":
                uses_ctypes = ctypes_from_import = True
            if base == "subprocess":
                uses_subprocess = True
        elif isinstance(node, ast.Attribute):
            if isinstance(node.ctx, ast.Store):
                ffi_writes.add(node.attr)
            if isinstance(node.value, ast.Name) and node.value.id == "ctypes":
                ctypes_attrs.add(node.attr)
        elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
              and node.func.attr in ("CDLL", "load_trusted_system_soname") and node.args):
            cdll_args.append(node.args[0])
            cdll_calls.append(node)

    process_only = bool(cdll_args) and all(isinstance(a, ast.Constant) and a.value is None for a in cdll_args)
    has_typed_ffi, ffi_mode = _compute_ffi_mode(
        uses_ctypes, ctypes_from_import, ffi_writes, cdll_calls, ctypes_attrs, parents, nodes,
    )
    fn_stats = _collect_fn_metrics(nodes, parents)
    return {
        "loc": _count_lines_bytes(raw),
        "summary": _first_line(doc),
        "has_doc": bool(doc),
        "uses_ctypes": uses_ctypes,
        "so_targets": [] if process_only else sorted(set(_SO_RE.findall(src))),
        "has_typed_ffi": has_typed_ffi,
        "ffi_mode": ffi_mode,
        "uses_subprocess": uses_subprocess,
        "runtime_paths": sorted(set(_SOCK_RE.findall(src))),
        **fn_stats,
    }


def _discover_python_lists(hearth_root: Path) -> tuple[list[str], list[str]]:
    py_non_test: list[str] = []
    py_tests: list[str] = []
    for f in sorted(os.listdir(hearth_root)):
        if f.endswith(".py"):
            (py_tests if f.startswith("test_") or f == "tests.py" else py_non_test).append(f)
    pkg_dir = hearth_root / "packaging"
    if pkg_dir.is_dir():
        for p in sorted(pkg_dir.glob("*.py")):
            py_non_test.append(p.relative_to(hearth_root).as_posix())
    src_dir = hearth_root / "src"
    if src_dir.is_dir():
        for p in sorted(src_dir.rglob("*.py")):
            if "__pycache__" in p.parts:
                continue
            rel = p.relative_to(hearth_root)
            if len(rel.parts) > 3:
                raise ValueError(f"Nested Python module forbidden under flat src/<domain>/ layout: {rel.as_posix()}")
            py_non_test.append(rel.as_posix())
    tests_dir = hearth_root / "tests"
    if tests_dir.is_dir():
        for p in sorted(tests_dir.rglob("*.py")):
            if "__pycache__" in p.parts:
                continue
            if p.name.startswith("test_") or p.name == "tests.py":
                py_tests.append(p.relative_to(hearth_root).as_posix())
    py_non_test.sort()
    py_tests.sort()
    return py_non_test, py_tests


def extract_python_modules(
    hearth_root: Path,
    python_graph_mod: Any,
    sources: dict[str, dict[str, Any]] | None = None,
    cache: CacheStore | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str], dict[str, int]]:
    """Extract all non-test Python modules, test suites, and docstring statistics."""
    py_non_test, py_tests = _discover_python_lists(hearth_root)
    root_paths = set(py_non_test)
    rel_to_mod = {rel: Path(rel).stem for rel in py_non_test}
    flat_idx = python_graph_mod.flat_module_index(root_paths)
    ctx_hash = ""
    if sources is None:
        ctx_hash = hashlib.sha256(",".join(py_non_test).encode("utf-8")).hexdigest()[:16]

    modules: dict[str, dict[str, Any]] = {}
    doc_stats = {"mod_total": 0, "mod_doc": 0, "pub_fn_total": 0, "pub_fn_doc": 0, "pub_cls_total": 0, "pub_cls_doc": 0}
    active_keys: set[str] = set()

    for rel in py_non_test:
        mod = rel_to_mod[rel]
        path = hearth_root / rel
        cache_key = f"py_mod:{rel}"
        active_keys.add(cache_key)
        if cache:
            cached, size, digest = cache.lookup_file(cache_key, path, ctx_hash)
            raw = None
        else:
            raw, size, digest = read_and_hash(path)
            cached = None
        if cached is not None:
            metrics = cached["metrics"]
            imports = cached["imports"]
        else:
            if raw is None:
                raw, size, digest = cache.read_and_hash(path)
            src = raw.decode("utf-8", errors="replace")
            metrics = analyze_python_source(src, filename=str(path), raw_bytes=raw)
            if sources is not None:
                imports = sorted({
                    rel_to_mod[ref["target"]]
                    for ref in sources[rel]["references"]
                    if ref["target"] in rel_to_mod and ref.get("kind") not in {"dynamic", "runpy", "loader"}
                })
            else:
                tree = ast.parse(src, filename=str(path))
                refs = python_graph_mod.references(tree, rel, root_paths, {}, flat_idx)
                imports = sorted({
                    rel_to_mod[ref["target"]]
                    for ref in refs
                    if ref["target"] in rel_to_mod and ref.get("kind") not in {"dynamic", "runpy", "loader"}
                })
            if cache:
                cache.put(cache_key, size, digest, {"metrics": metrics, "imports": imports}, ctx_hash)

        if sources is not None:
            imports = sorted({
                rel_to_mod[ref["target"]]
                for ref in sources[rel]["references"]
                if ref["target"] in rel_to_mod and ref.get("kind") not in {"dynamic", "runpy", "loader"}
            })

        doc_stats["mod_total"] += 1
        doc_stats["mod_doc"] += int(bool(metrics["has_doc"]))
        doc_stats["pub_fn_total"] += int(metrics["public_functions"])
        doc_stats["pub_fn_doc"] += int(metrics["pub_fn_doc"])
        doc_stats["pub_cls_total"] += int(metrics["public_classes"])
        doc_stats["pub_cls_doc"] += int(metrics["pub_cls_doc"])

        modules[mod] = {
            "name": mod,
            "rel": rel,
            "path": f"HearthAV/{rel}",
            "loc": metrics["loc"],
            "summary": metrics["summary"],
            "imports": imports,
            "imported_by": [],
            "uses_ctypes": metrics["uses_ctypes"],
            "so_targets": metrics["so_targets"],
            "has_typed_ffi": metrics["has_typed_ffi"],
            "ffi_mode": metrics["ffi_mode"],
            "uses_subprocess": metrics["uses_subprocess"],
            "runtime_paths": metrics["runtime_paths"],
            "public_functions": metrics["public_functions"],
            "public_classes": metrics["public_classes"],
            "long_functions": metrics["long_functions"],
            "tests": [],
            "function_count": metrics["function_count"],
            "total_cc": metrics["total_cc"],
            "total_cog_c": metrics["total_cog_c"],
            "max_cog_c": metrics["max_cog_c"],
            "max_nesting": metrics["max_nesting"],
            "high_cog_fns": metrics["high_cog_fns"],
            "deep_nest_fns": metrics["deep_nest_fns"],
            "high_param_fns": metrics["high_param_fns"],
        }

    if cache:
        cache.prune_prefix("py_mod:", active_keys)

    for mod, info in modules.items():
        for dep in info["imports"]:
            if dep in modules:
                modules[dep]["imported_by"].append(mod)
    for info in modules.values():
        info["imported_by"].sort()

    if sources:
        for source, info in sources.items():
            if info["role"] != "test":
                continue
            for target in sorted({ref["target"] for ref in info["references"]}):
                if target in rel_to_mod:
                    modules[rel_to_mod[target]]["tests"].append(source)

    return modules, py_tests, doc_stats
