# SPDX-License-Identifier: GPL-2.0-only
"""Classification, research-boundary, link, size-ratchet, and polyglot fitness gates.

Preserves backward compatibility with ``audit_classification``,
``audit_research_boundary``, ``audit_size_budgets``, and ``audit_markdown_links``
while adding opt-in polyglot ratchets via :func:`audit_polyglot_fitness` and
standalone probe helpers :func:`evaluate_snippet` / :func:`evaluate_file_fitness`.
"""
from __future__ import annotations

import ast
import hashlib
import os
from pathlib import Path
import re
from typing import Any

from .cache_store import CacheStore, read_and_hash, source_directories
from .extract_c_bpf import analyze_c_source
from .extract_py import analyze_python_source
from .extract_rust import analyze_rust_source

_REF_RE = re.compile(r"(?i)\bresearch[A-Za-z0-9_.-]*/[A-Za-z0-9_./-]+")
_JOIN_RE = re.compile(r"""(?i)['"](research[A-Za-z0-9_.-]*)['"]\s*/\s*['"]([A-Za-z0-9_./-]+)['"]""")
_ARCHIVE_REF_RE = re.compile(r"docs/archive(?:/[A-Za-z0-9_./-]+)?")
_BOUNDARY_EXTS = (
    ".py", ".sh", ".rs", ".c", ".h", ".toml", ".json",
    ".service", ".socket", ".timer", ".slice", ".policy", ".conf", ".js", ".pth",
)
_BOUNDARY_NAMES = frozenset({"Dockerfile", "Makefile"})
_PROD_ARCHIVE_PREFIXES = (
    "HearthAV/src/", "HearthAV/core/", "HearthAV/native/",
    "HearthAV/confinement/", "HearthAV/boot_rescue/", "HearthAV/packaging/",
)
_ALLOWED_SYMLINKS = {("HearthAV/LICENSE", "../LICENSE")}
_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def _check_one_way_ratchet(
    label: str, cap_name: str, observed: dict[str, int],
    threshold: int, caps: dict[str, Any], strict_ge: bool = False,
) -> list[str]:
    """Enforce a non-growing ratchet for a dict of ``{item_key: measured_value}``."""
    errors: list[str] = []
    for key, val in sorted(observed.items()):
        if not (val >= threshold if strict_ge else val > threshold):
            continue
        if key in caps:
            cap = int(caps[key])
            if val > cap:
                errors.append(f"{label} {key} grew past legacy cap ({val} > {cap}; budget {threshold})")
        else:
            errors.append(f"{label} {key} exceeds budget ({val} vs {threshold}) — decompose or refactor")
    for key, raw_cap in sorted(caps.items()):
        cap = int(raw_cap)
        val = observed.get(key)
        still_over = val is not None and (val >= threshold if strict_ge else val > threshold)
        if not still_over:
            errors.append(f"Stale {cap_name} entry: {key} now satisfies budget {threshold} — remove cap")
        elif val < cap:
            errors.append(f"Ratchet {cap_name}: {key} shrank to {val} (cap is {cap}) — lower the cap")
    return errors


def audit_classification(
    manifest: dict[str, Any], py_mods: dict[str, dict[str, Any]],
    rust_items: dict[str, dict[str, Any]], trust: dict[str, Any], hearth_root: Path,
) -> tuple[dict[str, dict[str, str]], list[str]]:
    """Verify every Python module, Rust member, systemd unit, and native C/H file is classified."""
    errors: list[str] = []
    subs = manifest["subsystems"]
    mod_to_sub: dict[str, str] = {}
    rust_to_sub: dict[str, str] = {}
    unit_to_sub: dict[str, str] = {}
    c_to_sub: dict[str, str] = {}

    for sub in subs:
        sid = sub["id"]
        for m in sub["py_modules"]:
            if m in mod_to_sub:
                errors.append(f"Duplicate Python module in subsystems.json: {m}")
            if m not in py_mods:
                errors.append(f"Missing Python module declared in subsystems.json: {m}.py")
            mod_to_sub[m] = sid
        for rc in sub["rust_crates"] + sub["rust_bins"]:
            if rc in rust_to_sub:
                errors.append(f"Duplicate Rust workspace member in subsystems.json: {rc}")
            if rc not in rust_items:
                errors.append(f"Missing Rust workspace member declared in subsystems.json: {rc}")
            rust_to_sub[rc] = sid
        for u in sub["systemd_units"]:
            if u in unit_to_sub:
                errors.append(f"Duplicate systemd unit in subsystems.json: {u}")
            unit_to_sub[u] = sid
        for cf in sub["c_files"]:
            if cf in c_to_sub:
                errors.append(f"Duplicate C/H file in subsystems.json: {cf}")
            if not (hearth_root / cf).is_file():
                errors.append(f"Missing C/H file declared in subsystems.json: {cf}")
            c_to_sub[cf] = sid

    errors.extend(f"Unclassified root Python module: HearthAV/{m}.py — add it to HearthAV/docs/subsystems.json" for m in sorted(py_mods) if m not in mod_to_sub)
    errors.extend(f"Unclassified Rust workspace member: {rc} — add it to HearthAV/docs/subsystems.json" for rc in sorted(rust_items) if rc not in rust_to_sub)
    actual_units = {u["unit"] for u in trust["units"]}
    errors.extend(f"Unclassified systemd unit: HearthAV/{u} — add it to HearthAV/docs/subsystems.json" for u in sorted(actual_units) if u not in unit_to_sub)
    errors.extend(f"Stale systemd unit in subsystems.json: HearthAV/{u} does not exist" for u in sorted(unit_to_sub) if u not in actual_units)

    native_c = [f for f in sorted(os.listdir(hearth_root)) if f.endswith((".c", ".h")) and not f.startswith("test_")]
    native_dir = hearth_root / "native"
    if native_dir.is_dir():
        native_c.extend(p.relative_to(hearth_root).as_posix() for p in sorted(native_dir.rglob("*")) if p.is_file() and p.suffix in {".c", ".h"} and not p.name.startswith("test_"))
    errors.extend(f"Unclassified C/H file: HearthAV/{f} — add it to HearthAV/docs/subsystems.json" for f in native_c if f not in c_to_sub)

    sub_priv = {sub["id"]: sub["privilege"] for sub in subs}
    for u in trust["units"]:
        is_priv_caps = "PRIVILEGED_CAPS" in u["flags"]
        is_default_root = "DEFAULT_UID_CHECK" in u["flags"] and "ZERO_CAPS" not in u["flags"]
        if is_priv_caps or is_default_root:
            owner = unit_to_sub.get(u["unit"])
            if owner and sub_priv.get(owner) != "privileged-kernel":
                reason = "holds Linux capabilities" if is_priv_caps else "runs as root/default without empty CapabilityBoundingSet="
                errors.append(f"Privilege-tier mismatch: HearthAV/{u['unit']} {reason} but belongs to '{owner}' ({sub_priv.get(owner)}) instead of a privileged-kernel subsystem")
    return {"mod_to_sub": mod_to_sub, "rust_to_sub": rust_to_sub, "unit_to_sub": unit_to_sub}, errors


def _is_boundary_candidate(p: Path, fname: str, entrypoints: set[Path]) -> bool:
    """Return True if *p* should be scanned for research and archive boundary references."""
    if fname.startswith(".") or fname.endswith(".md"):
        return False
    if fname.endswith(_BOUNDARY_EXTS) or fname in _BOUNDARY_NAMES or p in entrypoints:
        return True
    if "." not in fname:
        try:
            with open(p, "rb") as fh:
                return fh.read(2) == b"#!"
        except OSError:
            return False
    return False


def _ast_research_joins(txt: str) -> set[str]:
    """Detect dynamic Python path joins targeting top-level ``research*`` trees."""
    try:
        tree = ast.parse(txt)
    except SyntaxError:
        return set()
    hits: set[str] = set()
    for node in ast.walk(tree):
        parts: list[str] = []
        if isinstance(node, ast.Call):
            fn = node.func
            is_join = (
                (isinstance(fn, ast.Attribute) and fn.attr in ("join", "joinpath"))
                or (isinstance(fn, ast.Name) and fn.id == "Path")
            )
            if is_join:
                parts = [
                    a.value for a in node.args
                    if isinstance(a, ast.Constant) and isinstance(a.value, str)
                ]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            if isinstance(node.right, ast.Constant) and isinstance(node.right.value, str):
                if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
                    parts = [node.left.value, node.right.value]
                elif isinstance(node.left, ast.Call) and node.left.args:
                    first = node.left.args[-1]
                    if isinstance(first, ast.Constant) and isinstance(first.value, str):
                        parts = [first.value, node.right.value]
        for idx, part in enumerate(parts):
            seg = part.strip("/")
            if re.fullmatch(r"(?i)research[A-Za-z0-9_.-]*", seg) and idx + 1 < len(parts):
                tail = "/".join(p.strip("/") for p in parts[idx + 1 :] if p.strip("/"))
                if tail:
                    hits.add(f"{seg}/{tail}")
    return hits


def _scan_boundary_text(p: Path, txt: str, rel: str) -> tuple[list[str], bool]:
    """Extract sorted ``research*`` targets and whether a forbidden ``docs/archive`` ref exists."""
    targets = set(_REF_RE.findall(txt)) | {f"{a}/{b}" for a, b in _JOIN_RE.findall(txt)}
    if p.suffix == ".py":
        targets |= _ast_research_joins(txt)
    archive_hit = False
    if rel in ("build-release.sh", "install-hearthav.sh") or rel.startswith(_PROD_ARCHIVE_PREFIXES):
        for m in _ARCHIVE_REF_RE.finditer(txt):
            prefix = txt[max(0, m.start() - 12) : m.start()]
            if ":!" not in prefix:
                archive_hit = True
                break
    return sorted(targets), archive_hit


def _scan_symlinks_and_markdown(
    hearth_root: Path, repo_root: Path, cache: CacheStore | None = None,
) -> tuple[list[str], list[Path]]:
    """Collect forbidden symlink errors and ``.md`` files in a single recursive ``os.scandir`` walk."""
    memo_key = (hearth_root, repo_root)
    if cache and cache.enabled and memo_key in cache._tree_scan:
        return cache._tree_scan[memo_key]
    sym_errs: list[str] = []
    md_files: list[Path] = []
    stack: list[tuple[str, bool]] = [(str(hearth_root), False)]
    while stack:
        cur, in_pycache = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    name = entry.name
                    if entry.is_symlink():
                        if not in_pycache:
                            rel = os.path.relpath(entry.path, repo_root).replace(os.sep, "/")
                            dest = os.readlink(entry.path)
                            if (rel, dest) not in _ALLOWED_SYMLINKS:
                                sym_errs.append(f"Forbidden symlink in HearthAV/: {rel} -> {dest}")
                    elif name.endswith(".md"):
                        md_files.append(Path(entry.path))
                    elif name != "target" and entry.is_dir(follow_symlinks=False):
                        stack.append((entry.path, in_pycache or name == "__pycache__"))
        except OSError:
            continue
    result = (sym_errs, md_files)
    if cache and cache.enabled:
        cache._tree_scan[memo_key] = result
    return result


def _audit_symlinks(
    hearth_root: Path, repo_root: Path, cache: CacheStore | None = None,
) -> list[str]:
    """Reject symlinks inside ``HearthAV/`` outside the explicit LICENSE allowlist."""
    return list(_scan_symlinks_and_markdown(hearth_root, repo_root, cache)[0])


def audit_research_boundary(
    manifest: dict[str, Any], hearth_root: Path, repo_root: Path, cache: CacheStore | None = None,
) -> tuple[list[dict[str, str]], list[str]]:
    """Detect unallowlisted production references to ``research*/``, ``docs/archive``, and symlinks."""
    allow = {(r["source"], r["target"]): r["reason"] for r in manifest.get("allowlisted_research_refs", [])}
    entrypoints = {hearth_root / name for sub in manifest["subsystems"] for name in sub.get("py_entrypoints", ())}
    found: list[dict[str, str]] = []
    violations: list[str] = []
    used_allow: set[tuple[str, str]] = set()
    active_keys: set[str] = set()

    for src, tgt in sorted(allow):
        if src.startswith("HearthAV/src/"):
            violations.append(f"Forbidden shipped-runtime allowlisted_research_refs entry: {src} -> {tgt}")

    entrypoint_names = {p.name for p in entrypoints}
    candidates: list[tuple[Path, str]] = []
    for root_p, files in source_directories(hearth_root, cache):
        rel_dir = os.path.relpath(root_p, repo_root).replace(os.sep, "/")
        for f in sorted(files):
            if f.startswith(".") or f.endswith(".md"):
                continue
            if not (f.endswith(_BOUNDARY_EXTS) or f in _BOUNDARY_NAMES or f in entrypoint_names or "." not in f):
                continue
            p = root_p / f
            if _is_boundary_candidate(p, f, entrypoints):
                candidates.append((p, f"{rel_dir}/{f}"))
    for top_name in ("build-release.sh", "install-hearthav.sh"):
        tp = repo_root / top_name
        if tp.is_file() and not tp.is_symlink():
            candidates.append((tp, top_name))

    for p, rel in candidates:
        key = f"rref:{rel}"
        active_keys.add(key)
        cached = None
        if cache:
            cached, size, digest = cache.lookup_file(key, p)
        if cached is None:
            raw, size, digest = cache.read_and_hash(p) if cache else read_and_hash(p)
            txt = raw.decode("utf-8", errors="replace")
            targets, archive_hit = _scan_boundary_text(p, txt, rel)
            cached = {"targets": targets, "archive": archive_hit}
            if cache:
                cache.put(key, size, digest, cached)
        targets = cached["targets"] if isinstance(cached, dict) else cached
        if isinstance(cached, dict) and cached.get("archive"):
            violations.append(f"Forbidden production->archive reference: {rel} -> docs/archive")
        for target in targets:
            pair = (rel, target)
            if pair in allow:
                used_allow.add(pair)
                found.append({"source": rel, "target": target, "status": "allowlisted", "reason": allow[pair]})
            else:
                found.append({"source": rel, "target": target, "status": "unallowlisted", "reason": "Add to allowlisted_research_refs or decouple"})
                violations.append(f"Unallowlisted production->research reference: {rel} -> {target}")

    violations.extend(_audit_symlinks(hearth_root, repo_root, cache))
    if cache:
        cache.prune_prefix("rref:", active_keys)
    # Source directories arrive in filesystem order. Both the Markdown ledger
    # and codebase_graph.json must reproduce across checkouts and filesystems.
    found.sort(key=lambda row: (row["source"], row["target"]))
    violations.sort()
    violations.extend(f"Stale allowlisted_research_refs entry in subsystems.json: {s} -> {t}" for s, t in sorted(set(allow) - used_allow))
    return found, violations


def _check_loc_map(
    label: str, cap_name: str, items: dict[str, int], max_loc: int,
    caps: dict[str, Any], stale_unit: str, strict_ge: bool = False,
) -> list[str]:
    """Check file/function LOC budget + one-way ratchet preserving historical messages."""
    errs: list[str] = []
    for key, loc in sorted(items.items()):
        if not (loc >= max_loc if strict_ge else loc > max_loc):
            continue
        if key in caps:
            cap = int(caps[key])
            if loc > cap:
                op = "<" if strict_ge else "<="
                errs.append(f"{label} {key} grew past legacy cap ({loc} > {cap} LOC; budget {op} {max_loc} LOC)")
        else:
            op = ">=" if strict_ge else ">"
            errs.append(f"{label} {key} exceeds modularity budget ({loc} {op} {max_loc} LOC) — decompose or split")
    for key, raw_cap in sorted(caps.items()):
        cap = int(raw_cap)
        if key not in items or (items[key] < max_loc if strict_ge else items[key] <= max_loc):
            errs.append(f"Stale {cap_name} entry in subsystems.json: {key} {stale_unit} — remove cap")
        elif items[key] < cap:
            errs.append(f"Ratchet {cap_name} in subsystems.json: {key} shrank to {items[key]} LOC (cap is {cap}) — lower the cap")
    return errs


def audit_size_budgets(
    manifest: dict[str, Any], py_mods: dict[str, dict[str, Any]], rust_items: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], list[str]]:
    """Enforce Python/Rust file-size, function-length, and docstring ratchet budgets."""
    budgets = manifest.get("size_budgets")
    if not isinstance(budgets, dict):
        return {}, ["Missing 'size_budgets' block in HearthAV/docs/subsystems.json"]
    max_py_mod = int(budgets.get("max_py_module_loc", 2000))
    max_py_fn = int(budgets.get("max_py_function_loc", 300))
    max_rs_file = int(budgets.get("max_rust_file_loc", 2500))
    require_py_doc = bool(budgets.get("require_py_module_docstrings", True))
    legacy_mod = dict(budgets.get("legacy_py_module_caps", {}))
    legacy_fn = dict(budgets.get("legacy_py_function_caps", {}))
    legacy_rs = dict(budgets.get("legacy_rust_file_caps", {}))

    errors: list[str] = []
    py_locs = {f"{m}.py": int(info["loc"]) for m, info in py_mods.items()}
    errors.extend(_check_loc_map("Python module", "legacy_py_module_caps", py_locs, max_py_mod, legacy_mod, f"fits within {max_py_mod} LOC"))
    if require_py_doc:
        for mod_name, info in sorted(py_mods.items()):
            if not info.get("summary") or info.get("summary") == "(no docstring)":
                errors.append(f"Missing module docstring in HearthAV/{info.get('rel', mod_name + '.py')} — every Python module must declare a top-level docstring")

    obs_long_fns: dict[str, int] = {}
    for mod_name, info in sorted(py_mods.items()):
        for fn in info.get("long_functions", []):
            fn_loc = int(fn["loc"])
            if fn_loc >= max_py_fn:
                key = f"{mod_name}.py:{fn.get('qualname') or fn['name']}"
                obs_long_fns[key] = max(obs_long_fns.get(key, 0), fn_loc)
    errors.extend(_check_loc_map("Python function", "legacy_py_function_caps", obs_long_fns, max_py_fn, legacy_fn, f"is now < {max_py_fn} LOC or removed", strict_ge=True))

    rs_by_path = {
        f["path"]: int(f["loc"]) for item in rust_items.values() for f in item.get("files", [])
        if "/target/" not in f["path"] and not f["path"].startswith("target/")
    }
    errors.extend(_check_loc_map("Rust source file", "legacy_rust_file_caps", rs_by_path, max_rs_file, legacy_rs, f"fits within {max_rs_file} LOC"))

    return {
        "max_py_module_loc": max_py_mod, "max_py_function_loc": max_py_fn, "max_rust_file_loc": max_rs_file,
        "require_py_module_docstrings": require_py_doc,
        "largest_py_module_loc": max(py_locs.values(), default=0),
        "largest_rust_file_loc": max(rs_by_path.values(), default=0),
        "py_modules_over_budget": sum(1 for v in py_locs.values() if v > max_py_mod),
        "py_functions_over_budget": len(obs_long_fns),
        "rust_files_over_budget": sum(1 for v in rs_by_path.values() if v > max_rs_file),
        "legacy_py_module_caps": dict(sorted(legacy_mod.items())),
        "legacy_py_function_caps": dict(sorted(legacy_fn.items())),
        "legacy_rust_file_caps": dict(sorted(legacy_rs.items())),
    }, errors


def _audit_py_cognitive_and_orphans(
    budgets: dict[str, Any], py_mods: dict[str, dict[str, Any]],
) -> tuple[list[str], list[str], dict[str, int]]:
    errors: list[str] = []
    advisories: list[str] = []
    cog_obs: dict[str, int] = {}
    nest_obs: dict[str, int] = {}
    high_param_count = high_mod_cog_count = 0
    orphans: list[str] = []
    untested: list[str] = []

    for mod_name, info in sorted(py_mods.items()):
        for fn in info.get("high_cog_fns", []):
            key = f"{mod_name}.py:{fn.get('qualname') or fn['name']}"
            cog_obs[key] = max(cog_obs.get(key, 0), int(fn["cog_c"]))
        for fn in info.get("deep_nest_fns", []):
            key = f"{mod_name}.py:{fn.get('qualname') or fn['name']}"
            nest_obs[key] = max(nest_obs.get(key, 0), int(fn["max_nesting"]))
        for fn in info.get("high_param_fns", []):
            high_param_count += 1
            advisories.append(f"Meta-Goodhart advisory: {mod_name}.py:{fn['name']} has {fn['params']} parameters (> 7)")
        if int(info.get("total_cog_c", 0)) > 250:
            high_mod_cog_count += 1
            advisories.append(f"Meta-Goodhart advisory: {mod_name}.py has total CogC={info['total_cog_c']} (> 250)")
        if not info.get("tests"):
            untested.append(f"{mod_name}.py")
            if not info.get("imported_by"):
                orphans.append(f"{mod_name}.py")

    if "max_py_cog_c" in budgets:
        errors.extend(_check_one_way_ratchet("Python function CogC", "legacy_py_cog_c_caps", cog_obs, int(budgets["max_py_cog_c"]), dict(budgets.get("legacy_py_cog_c_caps", {}))))
    if "max_py_nesting" in budgets:
        errors.extend(_check_one_way_ratchet("Python function nesting", "legacy_py_nesting_caps", nest_obs, int(budgets["max_py_nesting"]), dict(budgets.get("legacy_py_nesting_caps", {})), strict_ge=True))
    if budgets.get("forbid_new_py_orphans"):
        legacy_orph = set(budgets.get("legacy_py_orphan_modules", []))
        errors.extend(f"New orphan Python module (0 fan-in, 0 tests): {o}" for o in orphans if o not in legacy_orph)
        errors.extend(f"Stale legacy_py_orphan_modules entry: {o} is no longer orphaned — remove it" for o in sorted(legacy_orph - set(orphans)))
    if budgets.get("forbid_new_py_untested"):
        legacy_unt = set(budgets.get("legacy_py_untested_modules", []))
        errors.extend(f"New untested Python module (0 static test refs): {u}" for u in untested if u not in legacy_unt)
        errors.extend(f"Stale legacy_py_untested_modules entry: {u} now has test references — remove it" for u in sorted(legacy_unt - set(untested)))

    return errors, advisories, {
        "py_high_cog_fns_gt_50": len(cog_obs), "py_deep_nest_fns_ge_6": len(nest_obs),
        "py_high_param_fns_gt_7": high_param_count, "py_high_total_cog_modules": high_mod_cog_count,
        "py_orphan_modules": len(orphans), "py_untested_modules": len(untested),
    }


def _audit_rust_c_sh_dsm(
    budgets: dict[str, Any], rust_items: dict[str, dict[str, Any]],
    c_bash: dict[str, Any], dsm: dict[str, Any], tcb: dict[str, Any],
) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []
    rs_long_obs: dict[str, int] = {}
    unsafe_total = unwrap_total = 0
    for item in rust_items.values():
        unsafe_total += int(item.get("unsafe_tokens", 0))
        unwrap_total += int(item.get("unwrap_tokens", 0))
        for fn in item.get("long_functions", []):
            key = f"{fn['file']}:{fn['name']}"
            rs_long_obs[key] = max(rs_long_obs.get(key, 0), int(fn["loc"]))

    if "max_rust_fn_loc" in budgets:
        errors.extend(_check_one_way_ratchet("Rust function", "legacy_rust_fn_caps", rs_long_obs, int(budgets["max_rust_fn_loc"]), dict(budgets.get("legacy_rust_fn_caps", {})), strict_ge=True))
    if "max_rust_unsafe_tokens" in budgets and unsafe_total > int(budgets["max_rust_unsafe_tokens"]):
        errors.append(f"Rust unsafe token count regressed ({unsafe_total} > {budgets['max_rust_unsafe_tokens']})")
    if "max_rust_unwrap_tokens" in budgets and unwrap_total > int(budgets["max_rust_unwrap_tokens"]):
        errors.append(f"Rust non-test .unwrap( count regressed ({unwrap_total} > {budgets['max_rust_unwrap_tokens']})")

    c_obs = {r["file"]: int(r["loc"]) for r in c_bash.get("c_files", [])}
    bpf_obs = {r["file"]: int(r["loc"]) for r in c_bash.get("c_files", []) if r.get("is_bpf")}
    bpf_sha = {r["file"]: str(r["sha256"]) for r in c_bash.get("c_files", []) if r.get("is_bpf") and r.get("sha256")}
    sh_obs = {r["file"]: int(r["loc"]) for r in c_bash.get("sh_files", [])}
    if "max_c_file_loc" in budgets:
        errors.extend(_check_one_way_ratchet("C/H file", "legacy_c_file_caps", c_obs, int(budgets["max_c_file_loc"]), dict(budgets.get("legacy_c_file_caps", {}))))
    for path, cap in sorted(dict(budgets.get("legacy_bpf_freeze_caps", {})).items()):
        actual = bpf_obs.get(path)
        if actual is None:
            errors.append(f"Stale legacy_bpf_freeze_caps entry: {path} does not exist")
        elif actual > int(cap):
            errors.append(f"Frozen legacy BPF file {path} grew ({actual} > {cap} LOC)")
    for path, expected_sha in sorted(dict(budgets.get("legacy_bpf_freeze_sha256", {})).items()):
        actual_sha = bpf_sha.get(path)
        if actual_sha is None:
            errors.append(f"Frozen legacy BPF file {path} missing SHA-256 digest (cannot verify freeze)")
        elif actual_sha != str(expected_sha):
            errors.append(f"Frozen legacy BPF file {path} content modified (sha256 {actual_sha[:12]} != {str(expected_sha)[:12]})")
    if "max_sh_file_loc" in budgets:
        errors.extend(_check_one_way_ratchet("Shell script", "legacy_sh_file_caps", sh_obs, int(budgets["max_sh_file_loc"]), dict(budgets.get("legacy_sh_file_caps", {}))))

    sub_dsm = dsm.get("subsystem_python", {})
    rs_dsm = dsm.get("rust_workspace", {})
    if "max_subsystem_scc" in budgets and int(sub_dsm.get("max_scc_size", 0)) > int(budgets["max_subsystem_scc"]):
        errors.append(f"Subsystem SCC size {sub_dsm['max_scc_size']} exceeds cap {budgets['max_subsystem_scc']}")
    if "max_subsystem_pc_pct" in budgets and float(sub_dsm.get("propagation_cost_pct", 0.0)) > float(budgets["max_subsystem_pc_pct"]):
        errors.append(f"Subsystem PC {sub_dsm['propagation_cost_pct']}% exceeds cap {budgets['max_subsystem_pc_pct']}%")
    if budgets.get("forbid_upward_stratum_edges"):
        missing_strata = sub_dsm.get("missing_strata") or []
        if missing_strata:
            errors.append(f"Missing subsystem stratum declaration(s) disable DAG audit: {', '.join(missing_strata)}")
        if int(sub_dsm.get("upward_stratum_violations_count", 0)) > 0:
            errors.append(f"Found {sub_dsm['upward_stratum_violations_count']} upward stratum edge violations")
        if int(rs_dsm.get("upward_stratum_violations_count", 0)) > 0:
            errors.append(f"Found {rs_dsm['upward_stratum_violations_count']} Rust upward stratum edge violations")
    max_rs_scc = int(budgets.get("max_rust_scc", 1))
    if ("max_rust_scc" in budgets or budgets.get("forbid_upward_stratum_edges")) and int(rs_dsm.get("max_scc_size", 0)) > max_rs_scc:
        errors.append(f"Rust workspace SCC size {rs_dsm['max_scc_size']} exceeds cap {max_rs_scc}")
    priv_loc = int(tcb.get("privileged_kernel_total_loc", 0))
    if "max_privileged_kernel_loc" in budgets and priv_loc > int(budgets["max_privileged_kernel_loc"]):
        errors.append(f"Privileged-kernel TCB LOC {priv_loc} exceeds cap {budgets['max_privileged_kernel_loc']}")

    return errors, {
        "rust_long_fns_ge_300": len(rs_long_obs), "rust_unsafe_tokens": unsafe_total,
        "rust_nontest_unwrap_tokens": unwrap_total, "c_total_loc": int(c_bash.get("c_total_loc", 0)),
        "c_files_gt_2500": sum(1 for v in c_obs.values() if v > 2500),
        "sh_total_loc": int(c_bash.get("sh_total_loc", 0)), "largest_sh_loc": max(sh_obs.values(), default=0),
    }


def audit_polyglot_fitness(
    manifest: dict[str, Any], py_mods: dict[str, dict[str, Any]], rust_items: dict[str, dict[str, Any]],
    c_bash_metrics: dict[str, Any], dsm: dict[str, Any], tcb: dict[str, Any],
) -> tuple[dict[str, Any], list[str], list[str]]:
    """Evaluate optional polyglot fitness ratchets and meta-Goodhart advisories."""
    budgets: dict[str, Any] = {}
    if isinstance(manifest.get("size_budgets"), dict):
        budgets.update(manifest["size_budgets"])
    if isinstance(manifest.get("architecture_budgets"), dict):
        budgets.update(manifest["architecture_budgets"])
    py_errs, advisories, py_counts = _audit_py_cognitive_and_orphans(budgets, py_mods)
    other_errs, other_counts = _audit_rust_c_sh_dsm(budgets, rust_items, c_bash_metrics, dsm, tcb)
    return {"counts": {**py_counts, **other_counts}, "dsm": dsm, "tcb": tcb, "advisory_count": len(advisories)}, py_errs + other_errs, advisories


def audit_markdown_links(
    hearth_root: Path, repo_root: Path, cache: CacheStore | None = None,
) -> tuple[int, list[tuple[str, str]]]:
    """Verify all local Markdown links across root docs and ``HearthAV/**/*.md``."""
    md_files = [p for p in (repo_root / "README.md", repo_root / "AGENTS.md", repo_root / "DEVELOPMENT.md") if p.is_file()]
    md_files.extend(_scan_symlinks_and_markdown(hearth_root, repo_root, cache)[1])
    checked = 0
    broken: list[tuple[str, str]] = []
    active_keys: set[str] = set()
    # Repeated links still count individually. Even a cached document must
    # check its targets again on the next run, relative to its own directory.
    exists_memo: dict[tuple[str, str], bool] = {}
    resolved_memo: dict[str, bool] = {}
    repo_root_str = str(repo_root)
    for mf in sorted(md_files):
        mf_str = str(mf)
        rel = os.path.relpath(mf_str, repo_root_str).replace(os.sep, "/")
        parent_str = os.path.dirname(mf_str)
        key = f"md:{rel}"
        active_keys.add(key)
        if cache:
            targets, size, digest = cache.lookup_file(key, mf)
            if targets is None:
                raw, size, digest = cache.read_and_hash(mf)
                txt = raw.decode("utf-8", errors="replace")
                targets = [t for m in _LINK_RE.finditer(txt) if (t := m.group(1).split("#")[0].strip()) and not t.startswith(("http://", "https://", "mailto:"))]
                cache.put(key, size, digest, targets)
        else:
            raw, size, digest = read_and_hash(mf)
            txt = raw.decode("utf-8", errors="replace")
            targets = [t for m in _LINK_RE.finditer(txt) if (t := m.group(1).split("#")[0].strip()) and not t.startswith(("http://", "https://", "mailto:"))]
        for target in targets:
            checked += 1
            location = parent_str, target
            ok = exists_memo.get(location)
            if ok is None:
                if target.startswith("/"):
                    resolved = os.path.normpath(target)
                elif ".." not in target and "/./" not in target and not target.startswith("./"):
                    resolved = f"{parent_str}/{target}"
                else:
                    resolved = os.path.normpath(f"{parent_str}/{target}")
                ok = resolved_memo.get(resolved)
                if ok is None:
                    ok = os.path.exists(resolved)
                    resolved_memo[resolved] = ok
                exists_memo[location] = ok
            if not ok:
                broken.append((rel, target))
    if cache:
        cache.prune_prefix("md:", active_keys)
    return checked, broken


def evaluate_snippet(code: str, lang: str, budgets: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate a single source snippet against optional fitness budgets."""
    norm, cfg, errors, advisories = lang.lower().lstrip("."), (budgets or {}), [], []
    if norm in {"py", "python"}:
        metrics = analyze_python_source(code, filename="<snippet.py>")
        if metrics.get("parse_error"):
            errors.append(f"Python snippet parse error (fail-closed): {metrics['parse_error']}")
        if cfg.get("max_py_cog_c") is not None and metrics["max_cog_c"] > int(cfg["max_py_cog_c"]):
            errors.append(f"Python snippet max CogC {metrics['max_cog_c']} > {cfg['max_py_cog_c']}")
        if cfg.get("max_py_nesting") is not None and metrics["max_nesting"] >= int(cfg["max_py_nesting"]):
            errors.append(f"Python snippet max nesting {metrics['max_nesting']} >= {cfg['max_py_nesting']}")
        if metrics["high_param_fns"]:
            advisories.append(f"{len(metrics['high_param_fns'])} function(s) exceed 7 parameters")
        if metrics["total_cog_c"] > 250:
            advisories.append(f"Module total CogC {metrics['total_cog_c']} > 250")
    elif norm in {"rs", "rust"}:
        metrics = analyze_rust_source(code, rel="<snippet.rs>")
        if metrics.get("parse_error"):
            errors.append(f"Rust snippet parse error (fail-closed): {metrics['parse_error']}")
        if cfg.get("max_rust_fn_loc") is not None and any(f["loc"] >= int(cfg["max_rust_fn_loc"]) for f in metrics["long_functions"]):
            errors.append(f"Rust snippet function >= {cfg['max_rust_fn_loc']} LOC")
        if cfg.get("max_rust_unsafe_tokens") is not None and metrics["unsafe_tokens"] > int(cfg["max_rust_unsafe_tokens"]):
            errors.append(f"Rust snippet unsafe tokens {metrics['unsafe_tokens']} > {cfg['max_rust_unsafe_tokens']}")
        if cfg.get("max_rust_unwrap_tokens") is not None and metrics["unwrap_tokens"] > int(cfg["max_rust_unwrap_tokens"]):
            errors.append(f"Rust snippet unwrap tokens {metrics['unwrap_tokens']} > {cfg['max_rust_unwrap_tokens']}")
    elif norm in {"c", "h"}:
        metrics = analyze_c_source(code, rel=f"<snippet.{norm}>")
        if metrics.get("parse_error"):
            errors.append(f"C/H snippet parse error (fail-closed): {metrics['parse_error']}")
        if cfg.get("max_c_file_loc") is not None and metrics["loc"] > int(cfg["max_c_file_loc"]):
            errors.append(f"C/H snippet LOC {metrics['loc']} > {cfg['max_c_file_loc']}")
    elif norm in {"sh", "bash"}:
        loc = code.count("\n") + (0 if not code or code.endswith("\n") else 1)
        metrics = {"loc": loc}
        if cfg.get("max_sh_file_loc") is not None and loc > int(cfg["max_sh_file_loc"]):
            errors.append(f"Shell snippet LOC {loc} > {cfg['max_sh_file_loc']}")
    else:
        raise ValueError(f"Unsupported language: {lang}")
    return {"lang": norm, "metrics": metrics, "errors": errors, "advisories": advisories}


def evaluate_file_fitness(path: Path, lang: str | None = None, budgets: dict[str, Any] | None = None) -> dict[str, Any]:
    """Read a regular file and evaluate it with :func:`evaluate_snippet`."""
    raw = path.read_bytes()
    result = evaluate_snippet(raw.decode("utf-8", errors="replace"), lang or path.suffix.lstrip("."), budgets=budgets)
    result["file"] = str(path)
    result["sha256"] = hashlib.sha256(raw).hexdigest()
    return result
