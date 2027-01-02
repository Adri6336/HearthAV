# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic manifest loader for monolithic or split subsystem manifests.

Supports both the legacy single file ``HearthAV/docs/subsystems.json`` and the
split directory layout ``HearthAV/docs/subsystems/`` (``_governance.json`` plus
one ``<id>.json`` file per subsystem). Performs strict structural validation
without importing or executing product code.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import stat
from typing import Any

MAX_MANIFEST_JSON_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_JSON_DEPTH = 32
_SUBSYSTEM_ID_RE = re.compile(r"\A[a-z][a-z0-9_]*\Z")

REQUIRED_SUBSYSTEM_KEYS = (
    "id",
    "name",
    "privilege",
    "purpose",
    "py_modules",
    "rust_crates",
    "rust_bins",
    "systemd_units",
    "c_files",
    "subdirs",
)

SUBSYSTEM_LIST_KEYS = (
    "py_modules",
    "py_entrypoints",
    "rust_crates",
    "rust_bins",
    "systemd_units",
    "c_files",
    "subdirs",
)

BUDGET_DICT_KEYS = (
    "legacy_py_module_caps",
    "legacy_py_function_caps",
    "legacy_rust_file_caps",
    "legacy_py_cog_c_caps",
    "legacy_py_nesting_caps",
    "legacy_py_orphan_modules",
    "legacy_py_untested_modules",
    "legacy_rust_fn_caps",
    "legacy_c_file_caps",
    "legacy_bpf_freeze_caps",
    "legacy_sh_file_caps",
)


def render_compiled_manifest(manifest: dict[str, Any]) -> str:
    """Deterministically serialize a compiled manifest dict to canonical JSON text."""
    ordered = dict(manifest)
    if isinstance(ordered.get("subsystems"), list):
        ordered["subsystems"] = sorted(ordered["subsystems"], key=lambda s: str(s.get("id", "")))
    return json.dumps(ordered, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def write_compiled_manifest(manifest: dict[str, Any], out_path: Path) -> str:
    """Write the deterministically compiled monolithic ``subsystems.json`` file."""
    text = render_compiled_manifest(manifest)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(text, encoding="utf-8")
    return text


def _json_depth_ok(raw: bytes, max_depth: int = MAX_MANIFEST_JSON_DEPTH) -> bool:
    """Reject deeply nested JSON bombs iteratively before calling ``json.loads``."""
    depth = 0
    in_str = escaped = False
    for b in raw:
        if in_str:
            if escaped:
                escaped = False
            elif b == 92:
                escaped = True
            elif b == 34:
                in_str = False
        elif b == 34:
            in_str = True
        elif b in (91, 123):
            depth += 1
            if depth > max_depth:
                return False
        elif b in (93, 125) and depth > 0:
            depth -= 1
    return True


def _read_json_object(path: Path) -> dict[str, Any]:
    """Read a bounded regular UTF-8 JSON file (O_NOFOLLOW) as a top-level object."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise ValueError(f"Refusing to open manifest JSON {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > MAX_MANIFEST_JSON_BYTES:
            raise ValueError(f"Manifest JSON is not a bounded regular file: {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, MAX_MANIFEST_JSON_BYTES - total + 1)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_JSON_BYTES:
                raise ValueError(f"Manifest JSON exceeds {MAX_MANIFEST_JSON_BYTES} bytes: {path}")
            chunks.append(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if not _json_depth_ok(raw, MAX_MANIFEST_JSON_DEPTH):
        raise ValueError(f"Manifest JSON nesting depth exceeds {MAX_MANIFEST_JSON_DEPTH}: {path}")

    def _reject_const(tok: str) -> Any:
        raise ValueError(f"Non-standard JSON constant rejected: {tok!r}")

    try:
        data = json.loads(raw.decode("utf-8"), parse_constant=_reject_const)
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError(f"Failed to parse manifest JSON {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Manifest JSON {path} must contain a top-level object")
    return data


def _load_split_manifest(sub_dir: Path) -> dict[str, Any]:
    """Deterministically merge ``_governance.json`` and sorted ``<id>.json`` files."""
    json_files = sorted(
        p for p in sub_dir.iterdir()
        if p.is_file() and p.suffix == ".json" and not p.name.startswith(".")
    )
    gov_path = sub_dir / "_governance.json"
    merged: dict[str, Any] = {}
    if gov_path.is_file():
        merged.update(_read_json_object(gov_path))
    subsystems: list[dict[str, Any]] = list(merged.get("subsystems", []))
    seen_ids = {s.get("id") for s in subsystems if isinstance(s, dict) and isinstance(s.get("id"), str)}
    for path in json_files:
        if path.name == "_governance.json":
            continue
        entry = _read_json_object(path)
        sid = entry.get("id")
        if sid is None:
            raise ValueError(f"Split subsystem file {path} is missing 'id'")
        if sid != path.stem:
            raise ValueError(f"Split subsystem file {path} id '{sid}' does not match filename stem '{path.stem}'")
        if sid in seen_ids:
            raise ValueError(f"Duplicate subsystem id '{sid}' in {path}")
        seen_ids.add(sid)
        subsystems.append(entry)
    subsystems.sort(key=lambda s: str(s.get("id", "")))
    merged["subsystems"] = subsystems
    return merged


def _assert_no_symlink_components(base: Path, rel_parts: tuple[str, ...]) -> None:
    """Verify no directory component under *base* is a symlink (defense vs parent-dir swap)."""
    cur = base
    for part in rel_parts:
        cur = cur / part
        if os.path.islink(cur):
            raise ValueError(f"Refusing to traverse symlinked manifest path component: {cur}")


def load_manifest(hearth_root: Path) -> dict[str, Any]:
    """Load split ``docs/subsystems/`` when present with JSON files, else ``docs/subsystems.json``."""
    _assert_no_symlink_components(hearth_root, ("docs",))
    sub_dir = hearth_root / "docs" / "subsystems"
    if os.path.islink(sub_dir):
        raise ValueError(f"Refusing to traverse symlinked manifest directory: {sub_dir}")
    if sub_dir.is_dir():
        has_json = any(
            p.is_file() and p.suffix == ".json" and not p.name.startswith(".")
            for p in sub_dir.iterdir()
        )
        if has_json:
            return _load_split_manifest(sub_dir)
    manifest_path = hearth_root / "docs" / "subsystems.json"
    return _read_json_object(manifest_path)


def _validate_subsystem(sub: Any, idx: int, seen_ids: set[str]) -> list[str]:
    """Validate a single subsystem object entry."""
    errors: list[str] = []
    if not isinstance(sub, dict):
        return [f"subsystems[{idx}] must be an object"]
    for key in REQUIRED_SUBSYSTEM_KEYS:
        if key not in sub:
            errors.append(f"subsystems[{idx}] missing required key '{key}'")
    sid = sub.get("id")
    if not isinstance(sid, str) or not _SUBSYSTEM_ID_RE.fullmatch(sid):
        errors.append(f"subsystems[{idx}].id must match ^[a-z][a-z0-9_]*$: {sid!r}")
    elif sid in seen_ids:
        errors.append(f"Duplicate subsystem id: '{sid}'")
    else:
        seen_ids.add(sid)
    for key in ("name", "privilege", "purpose"):
        if key in sub and not isinstance(sub[key], str):
            errors.append(f"subsystems[{idx}].{key} must be a string")
    for key in SUBSYSTEM_LIST_KEYS:
        if key in sub:
            val = sub[key]
            if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
                errors.append(f"subsystems[{idx}].{key} must be a list of strings")
    if "stratum" in sub and (isinstance(sub["stratum"], bool) or not isinstance(sub["stratum"], int)):
        errors.append(f"subsystems[{idx}].stratum must be an integer")
    return errors


def _validate_budgets(section_name: str, obj: Any) -> list[str]:
    """Validate ``size_budgets`` or ``architecture_budgets`` dict fields."""
    if not isinstance(obj, dict):
        return [f"'{section_name}' must be an object"]
    errors: list[str] = []
    for key in BUDGET_DICT_KEYS:
        if key in obj:
            val = obj[key]
            if key in ("legacy_py_orphan_modules", "legacy_py_untested_modules"):
                if not isinstance(val, (list, dict)):
                    errors.append(f"'{section_name}.{key}' must be a list or object")
            elif not isinstance(val, dict):
                errors.append(f"'{section_name}.{key}' must be an object")
    return errors


def _validate_research_programs(programs: Any, seen_ids: set[str] | None) -> list[str]:
    """Validate ``research_programs`` structure and live ``target_subsystems`` IDs."""
    if not isinstance(programs, list):
        return ["'research_programs' must be a list"]
    errors: list[str] = []
    for idx, item in enumerate(programs):
        if not isinstance(item, dict):
            errors.append(f"research_programs[{idx}] must be an object")
            continue
        for key in ("dir", "name", "status", "notes"):
            val = item.get(key)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"research_programs[{idx}].{key} must be a non-empty string")
        targets = item.get("target_subsystems")
        if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
            errors.append(f"research_programs[{idx}].target_subsystems must be a list of strings")
        elif seen_ids is not None:
            for tid in targets:
                if tid not in seen_ids:
                    errors.append(
                        f"research_programs[{idx}].target_subsystems references unknown subsystem '{tid}'"
                    )
    return errors


def validate_manifest_schema(manifest: dict[str, Any]) -> list[str]:
    """Validate a loaded manifest dictionary and return a list of error strings."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["Manifest must be a JSON object"]
    sv = manifest.get("schema_version")
    if sv is not None and (isinstance(sv, bool) or not isinstance(sv, int) or sv < 1):
        errors.append("'schema_version' must be a positive integer")
    subs = manifest.get("subsystems")
    seen_ids: set[str] | None = None
    if not isinstance(subs, list):
        errors.append("'subsystems' must be a list")
    else:
        seen_ids = set()
        for idx, sub in enumerate(subs):
            errors.extend(_validate_subsystem(sub, idx, seen_ids))
    if "size_budgets" in manifest:
        errors.extend(_validate_budgets("size_budgets", manifest["size_budgets"]))
    if "architecture_budgets" in manifest:
        errors.extend(_validate_budgets("architecture_budgets", manifest["architecture_budgets"]))
    if "allowlisted_research_refs" in manifest:
        refs = manifest["allowlisted_research_refs"]
        if not isinstance(refs, list):
            errors.append("'allowlisted_research_refs' must be a list")
        else:
            for idx, item in enumerate(refs):
                if not isinstance(item, dict) or not all(
                    isinstance(item.get(k), str) for k in ("source", "target", "reason")
                ):
                    errors.append(f"allowlisted_research_refs[{idx}] must have string source, target, and reason")
    if "research_programs" in manifest:
        errors.extend(_validate_research_programs(manifest["research_programs"], seen_ids))
    return errors
