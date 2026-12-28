# SPDX-License-Identifier: GPL-2.0-only
"""Stdlib-only shipping-closure engine and Phase-2 worker preload verifier.

Derives HearthAV's 5 flat runtime Python editions (``desktop``, ``portable``,
``setup``, ``offline``, ``rescue``) directly from declarative seeds and explicit
``dynamic_roots`` inside ``HearthAV/docs/subsystems/``, emits deterministic
``HearthAV/src/audit_policy/shipping_manifest.json`` with canonical SHA-256
self-integrity, and verifies that ``hearthshell_sandbox_worker.py`` pre-imports
every ``worker_preloads`` module strictly before Phase-2 Landlock+seccomp
lockdown.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any

EDITION_ORDER = ("desktop", "portable", "setup", "offline", "rescue")
MAX_MANIFEST_BYTES = 262_144
MANIFEST_REL = Path("src/audit_policy/shipping_manifest.json")
WORKER_REL = Path("src/hearthshell/hearthshell_sandbox_worker.py")


def canonical_json(value: Any) -> str:
    """Serialize *value* deterministically using ASCII canonical JSON."""
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False)


def compute_manifest_sha256(payload: dict[str, Any]) -> str:
    """Compute SHA-256 hex digest of a shipping manifest payload excluding ``sha256``."""
    stripped = {k: v for k, v in payload.items() if k != "sha256"}
    return hashlib.sha256(canonical_json(stripped).encode("ascii")).hexdigest()


def verify_shipping_manifest(data: Any) -> dict[str, Any]:
    """Validate structure and SHA-256 self-integrity of a loaded shipping manifest."""
    if not isinstance(data, dict):
        raise ValueError("Shipping manifest must be a JSON object")
    digest = data.get("sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("Shipping manifest missing valid 64-hex 'sha256'")
    actual = compute_manifest_sha256(data)
    if actual != digest:
        raise ValueError(f"Shipping manifest SHA-256 mismatch: expected {digest}, computed {actual}")
    required = (
        "schema_version",
        "desktop_py",
        "portable_py",
        "setup_extra_py",
        "offline_runtime_py",
        "offline_build_files",
        "rescue_py",
        "shell_modules",
        "immune_modules",
        "worker_preloads",
        "editions",
    )
    for key in required:
        if key not in data:
            raise ValueError(f"Shipping manifest missing required key '{key}'")
    return data


def load_shipping_manifest_file(path: Path) -> dict[str, Any]:
    """Read and integrity-verify ``shipping_manifest.json`` with ``O_NOFOLLOW`` and size cap."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > MAX_MANIFEST_BYTES:
            raise ValueError(f"Shipping manifest is not a bounded regular file: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_MANIFEST_BYTES - total + 1)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_BYTES:
                raise ValueError(f"Shipping manifest exceeds {MAX_MANIFEST_BYTES} bytes: {path}")
            chunks.append(chunk)
    finally:
        os.close(fd)

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-standard JSON constant rejected: {tok!r}")

    data = json.loads(b"".join(chunks).decode("utf-8"), parse_constant=_reject_const)
    return verify_shipping_manifest(data)


def _collect_subsystem_extras(manifest: dict[str, Any], key: str) -> list[str]:
    """Gather optional per-subsystem list entries (e.g., ``shell_modules``)."""
    out: list[str] = []
    for sub in manifest.get("subsystems", []):
        vals = sub.get(key)
        if isinstance(vals, list):
            out.extend(v for v in vals if isinstance(v, str))
    return out


def _collect_dynamic_roots(manifest: dict[str, Any], edition: str, ed_cfg: dict[str, Any]) -> list[str]:
    """Combine edition-level and per-subsystem ``dynamic_roots`` for *edition*."""
    roots = list(ed_cfg.get("dynamic_roots", []))
    for sub in manifest.get("subsystems", []):
        sub_roots = sub.get("dynamic_roots")
        if isinstance(sub_roots, dict):
            ed_roots = sub_roots.get(edition)
            if isinstance(ed_roots, list):
                roots.extend(r for r in ed_roots if isinstance(r, str))
    return sorted(set(roots))


def _closure(
    seeds: set[str],
    sources: dict[str, dict[str, Any]],
    *,
    exclude_kinds: set[str],
    skip_edges: set[tuple[str, str, str]],
) -> set[str]:
    """Compute transitive static dependency closure over *sources*."""
    visited: set[str] = set()
    stack = sorted(seeds)
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        if cur not in sources:
            raise ValueError(f"Shipping closure seed/root not found in source index: {cur}")
        visited.add(cur)
        for ref in sources[cur].get("references", []):
            kind = ref.get("kind", "")
            tgt = ref.get("target", "")
            if kind in exclude_kinds:
                continue
            if (cur, tgt, kind) in skip_edges:
                continue
            if tgt in sources and sources[tgt].get("role") != "test" and tgt not in visited:
                stack.append(tgt)
    return visited


def _dest_for_source(rel_path: str, ed_cfg: dict[str, Any]) -> str:
    """Map a repo-relative Python path to its flat staged destination for an edition."""
    overrides = ed_cfg.get("dest_overrides", {})
    if rel_path in overrides:
        return str(overrides[rel_path])
    prefix = str(ed_cfg.get("dest_prefix", ""))
    return prefix + Path(rel_path).name


def compute_shipping_manifest(
    manifest: dict[str, Any],
    sources: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Derive the complete deterministic ``shipping_manifest.json`` dict from manifest + source graph."""
    cfg = manifest.get("shipping_editions")
    if not isinstance(cfg, dict):
        raise ValueError("Missing 'shipping_editions' section in manifest")
    ed_defs = cfg.get("editions")
    if not isinstance(ed_defs, dict):
        raise ValueError("Missing 'shipping_editions.editions' mapping in manifest")

    editions_by_name: dict[str, dict[str, str]] = {}
    for edition in EDITION_ORDER:
        ed_cfg = ed_defs.get(edition)
        if not isinstance(ed_cfg, dict):
            raise ValueError(f"Missing shipping edition definition for '{edition}'")
        seeds: set[str] = set(ed_cfg.get("seeds", []))
        for inherit in ed_cfg.get("extends", []):
            if inherit not in editions_by_name:
                raise ValueError(f"Edition '{edition}' extends unknown/later edition '{inherit}'")
            seeds.update(editions_by_name[inherit].keys())
        seeds.update(_collect_dynamic_roots(manifest, edition, ed_cfg))
        skip_edges = {
            (str(edge[0]), str(edge[1]), str(edge[2]))
            for edge in ed_cfg.get("skip_edges", [])
        }
        closed = _closure(seeds, sources, exclude_kinds={"type"}, skip_edges=skip_edges)
        editions_by_name[edition] = {
            rel: _dest_for_source(rel, ed_cfg)
            for rel in sorted(closed)
        }

    # Invert to rel_path -> {edition: dest_path} matching tools/shipments.py shape.
    all_paths = sorted({p for mapping in editions_by_name.values() for p in mapping})
    editions_map: dict[str, dict[str, str]] = {}
    for rel in all_paths:
        entry = {ed: editions_by_name[ed][rel] for ed in EDITION_ORDER if rel in editions_by_name[ed]}
        editions_map[rel] = entry

    offline_build_files = list(cfg.get("offline_build_files", []))
    obf_set = set(offline_build_files)
    desktop_py = sorted(Path(p).name for p in editions_by_name["desktop"])
    portable_py = sorted(Path(p).name for p in editions_by_name["portable"])
    always_setup_extra = set(ed_defs["setup"].get("always_in_setup_extra", []))
    setup_extra_py = sorted(
        dest
        for rel, dest in editions_by_name["setup"].items()
        if rel not in editions_by_name["portable"] and (dest not in obf_set or dest in always_setup_extra)
    )
    rescue_py = sorted(Path(p).name for p in editions_by_name["rescue"])

    offline_cfg = ed_defs["offline"]
    offline_runtime_prefix = str(offline_cfg.get("dest_prefix", ""))
    offline_runtime_excludes = set(offline_cfg.get("runtime_list_excludes", []))
    offline_runtime_py = sorted(
        Path(rel).name
        for rel, dest in editions_by_name["offline"].items()
        if dest.startswith(offline_runtime_prefix) and rel not in offline_runtime_excludes
    )

    shell_modules = list(dict.fromkeys(list(cfg.get("shell_modules", [])) + _collect_subsystem_extras(manifest, "shell_modules")))
    immune_modules = list(dict.fromkeys(list(cfg.get("immune_modules", [])) + _collect_subsystem_extras(manifest, "immune_modules")))
    worker_preloads = sorted(set(cfg.get("worker_preloads", [])) | set(_collect_subsystem_extras(manifest, "worker_preloads")))

    payload: dict[str, Any] = {
        "schema_version": 1,
        "desktop_py": desktop_py,
        "portable_py": portable_py,
        "setup_extra_py": setup_extra_py,
        "offline_runtime_py": offline_runtime_py,
        "offline_build_files": offline_build_files,
        "rescue_py": rescue_py,
        "shell_modules": shell_modules,
        "immune_modules": immune_modules,
        "worker_preloads": worker_preloads,
        "editions": editions_map,
    }
    payload["sha256"] = compute_manifest_sha256(payload)
    return payload


def render_shipping_manifest(payload: dict[str, Any]) -> str:
    """Render deterministic formatted JSON text for ``shipping_manifest.json``."""
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _extract_imports_from_node(node: ast.AST) -> set[str]:
    """Collect bare imported module names within an AST subtree."""
    names: set[str] = set()
    for item in ast.walk(node):
        if isinstance(item, ast.Import):
            for alias in item.names:
                names.add(alias.name.split(".", 1)[0])
        elif isinstance(item, ast.ImportFrom) and item.module:
            names.add(item.module.split(".", 1)[0])
    return names


def verify_worker_preloads(worker_path: Path, worker_preloads: list[str]) -> list[str]:
    """Verify ``hearthshell_sandbox_worker.py`` pre-imports all *worker_preloads* before Phase-2 lockdown."""
    if not worker_preloads:
        return []
    tree = ast.parse(worker_path.read_text(encoding="utf-8"), filename=str(worker_path))
    preload_fn: ast.FunctionDef | None = None
    main_fn: ast.FunctionDef | None = None
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            if node.name == "_preload_hearthshell_modules":
                preload_fn = node
            elif node.name == "_main":
                main_fn = node
    errors: list[str] = []
    if preload_fn is None:
        return [f"{worker_path.name}: missing _preload_hearthshell_modules()"]
    if main_fn is None:
        return [f"{worker_path.name}: missing _main()"]

    preload_call_line: int | None = None
    phase2_call_line: int | None = None
    for node in ast.walk(main_fn):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id == "_preload_hearthshell_modules":
            preload_call_line = node.lineno if preload_call_line is None else min(preload_call_line, node.lineno)
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "hs_engage_phase2_confinement":
            phase2_call_line = node.lineno if phase2_call_line is None else min(phase2_call_line, node.lineno)

    if preload_call_line is None:
        errors.append(f"{worker_path.name}: _main() never calls _preload_hearthshell_modules()")
    if phase2_call_line is None:
        errors.append(f"{worker_path.name}: _main() never calls hs_engage_phase2_confinement()")
    if preload_call_line is not None and phase2_call_line is not None and preload_call_line >= phase2_call_line:
        errors.append(
            f"{worker_path.name}: _preload_hearthshell_modules() (L{preload_call_line}) "
            f"must execute before hs_engage_phase2_confinement() (L{phase2_call_line})"
        )

    preloaded = _extract_imports_from_node(preload_fn)
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            preloaded.update(_extract_imports_from_node(node))

    missing = sorted(set(worker_preloads) - preloaded)
    if missing:
        errors.append(
            f"{worker_path.name}: missing Phase-2 pre-imports before Landlock lockdown: {', '.join(missing)}"
        )
    return errors


def verify_shipping_parity(
    generated: dict[str, Any],
    reference_editions: dict[str, dict[str, str]],
) -> list[str]:
    """Compare closure-derived ``editions`` against reference shipments across all 5 editions."""
    errors: list[str] = []
    gen_editions = generated.get("editions", {})
    all_keys = sorted(set(gen_editions) | set(reference_editions))
    for key in all_keys:
        g_map = gen_editions.get(key)
        r_map = reference_editions.get(key)
        if g_map != r_map:
            if g_map is None:
                errors.append(f"Shipping parity missing source in closure: {key} (expected {r_map})")
            elif r_map is None:
                errors.append(f"Shipping parity extra source in closure: {key} (got {g_map})")
            else:
                errors.append(f"Shipping parity mismatch for {key}: got {g_map}, expected {r_map}")
    return errors


def check_and_build_manifest(
    hearth_root: Path,
    manifest: dict[str, Any],
    sources: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], str, list[str]]:
    """Compute shipping manifest and verify Phase-2 worker preloads."""
    payload = compute_shipping_manifest(manifest, sources)
    errors = verify_worker_preloads(hearth_root / WORKER_REL, payload["worker_preloads"])
    text = render_shipping_manifest(payload)
    return payload, text, errors
