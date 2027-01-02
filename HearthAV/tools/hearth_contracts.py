#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single-source ABI and wire-protocol contract compiler and drift checker.

Reads canonical JSON specs under ``HearthAV/contracts/``:
  - ``bpf_abi.json``       (active-core eBPF/Rust structs)
  - ``native_ffi.json``    (active-core C11/Python FFI structs)
  - ``ipc_protocols.json`` (Rust/Python enums, IPC frame keys, preferences keys)

Deterministically computes LP64 (x86_64) C11 struct layouts, generates and
drift-checks:
  - ``HearthAV/contracts/generated/abi_check.c``
  - ``HearthAV/contracts/generated/py_ffi_manifest.json``
  - ``HearthAV/core/crates/hearth-abi/src/contracts.rs``

Also verifies live Python ``ctypes.sizeof`` / ``struct.calcsize`` guards, live
Rust/Python IPC enum and frame-key parity, ``preferences_store.py`` keys, and
active-core C ``_Static_assert`` coverage (stdlib-only, zero external deps).
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
import io
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import tokenize
from typing import Any

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[2]

PRIMITIVE_TYPES: dict[str, tuple[int, int, str, str]] = {
    # type_name: (size, align, c_type, rust_type)
    "u8": (1, 1, "uint8_t", "u8"),
    "i8": (1, 1, "int8_t", "i8"),
    "char": (1, 1, "char", "u8"),
    "u16": (2, 2, "uint16_t", "u16"),
    "be16": (2, 2, "uint16_t", "u16"),
    "i16": (2, 2, "int16_t", "i16"),
    "u32": (4, 4, "uint32_t", "u32"),
    "be32": (4, 4, "uint32_t", "u32"),
    "i32": (4, 4, "int32_t", "i32"),
    "u64": (8, 8, "uint64_t", "u64"),
    "be64": (8, 8, "uint64_t", "u64"),
    "i64": (8, 8, "int64_t", "i64"),
    "usize": (8, 8, "size_t", "usize"),
    "ptr": (8, 8, "const void *", "usize"),
}

CTYPES_SIZES: dict[str, tuple[int, int]] = {
    "c_uint8": (1, 1),
    "c_int8": (1, 1),
    "c_ubyte": (1, 1),
    "c_byte": (1, 1),
    "c_char": (1, 1),
    "c_uint16": (2, 2),
    "c_int16": (2, 2),
    "c_uint32": (4, 4),
    "c_int32": (4, 4),
    "c_int": (4, 4),
    "c_uint": (4, 4),
    "c_uint64": (8, 8),
    "c_int64": (8, 8),
    "c_size_t": (8, 8),
    "c_ssize_t": (8, 8),
    "c_void_p": (8, 8),
    "c_char_p": (8, 8),
}

_ACTIVE_C_ROOTS = ("HearthAV/core/bpf", "HearthAV/native")
_LEGACY_C_ROOTS = ("HearthAV/confinement",)


class ContractError(RuntimeError):
    """Raised when any ABI or wire-protocol contract check fails."""


@dataclass(frozen=True)
class FieldLayout:
    """Computed LP64 layout for a single struct field."""

    name: str
    type_name: str
    count: int
    offset: int
    elem_size: int
    size: int
    align: int
    pad_before: int


@dataclass(frozen=True)
class StructLayout:
    """Computed LP64 layout for a complete struct."""

    name: str
    c_type: str
    rust_name: str
    header: str
    doc: str
    packed: bool
    align: int
    size: int
    tail_pad: int
    fields: tuple[FieldLayout, ...]


def _align_up(value: int, align: int) -> int:
    return (value + align - 1) & ~(align - 1)


def _load_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ContractError(f"Missing contract file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ContractError(f"Contract root must be a JSON object: {path}")
    return data


def load_specs(repo_root: Path) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Load the three canonical contract specifications."""
    cdir = repo_root / "HearthAV" / "contracts"
    return (
        _load_json(cdir / "bpf_abi.json"),
        _load_json(cdir / "native_ffi.json"),
        _load_json(cdir / "ipc_protocols.json"),
    )


def compute_layouts(spec: dict[str, Any]) -> dict[str, StructLayout]:
    """Deterministically compute C11 LP64 struct layouts and verify expected sizes."""
    layouts: dict[str, StructLayout] = {}
    for entry in spec.get("structs", []):
        name = str(entry["name"])
        packed = bool(entry.get("packed", False))
        offset = 0
        max_align = 1
        flist: list[FieldLayout] = []
        for f in entry["fields"]:
            fname = str(f["name"])
            ftype = str(f["type"])
            count = int(f.get("count", 1))
            if count < 1:
                raise ContractError(f"Struct {name}.{fname}: invalid array count {count}")
            if ftype in PRIMITIVE_TYPES:
                elem_size, elem_align, _, _ = PRIMITIVE_TYPES[ftype]
            elif ftype in layouts:
                elem_size = layouts[ftype].size
                elem_align = layouts[ftype].align
            else:
                raise ContractError(f"Struct {name}.{fname}: unknown type '{ftype}'")
            f_align = 1 if packed else elem_align
            aligned_off = _align_up(offset, f_align)
            pad_before = aligned_off - offset
            f_size = elem_size * count
            flist.append(
                FieldLayout(
                    name=fname,
                    type_name=ftype,
                    count=count,
                    offset=aligned_off,
                    elem_size=elem_size,
                    size=f_size,
                    align=f_align,
                    pad_before=pad_before,
                )
            )
            offset = aligned_off + f_size
            if f_align > max_align:
                max_align = f_align
        total_size = offset if packed else _align_up(offset, max_align)
        tail_pad = total_size - offset
        expected = int(entry["expected_size"])
        if total_size != expected:
            raise ContractError(
                f"Layout mismatch for {name}: computed {total_size} bytes, "
                f"expected {expected} bytes"
            )
        layouts[name] = StructLayout(
            name=name,
            c_type=str(entry.get("c_type", f"struct {name}")),
            rust_name=str(entry.get("rust_name", "")),
            header=str(entry.get("header", "")),
            doc=str(entry.get("doc", f"Wire contract struct {name}.")),
            packed=packed,
            align=max_align,
            size=total_size,
            tail_pad=tail_pad,
            fields=tuple(flist),
        )
    return layouts


def _c_field_decl(f: FieldLayout, layouts: dict[str, StructLayout]) -> str:
    if f.type_name in PRIMITIVE_TYPES:
        ctype = PRIMITIVE_TYPES[f.type_name][2]
    else:
        ctype = layouts[f.type_name].c_type
    if f.count > 1:
        return f"    {ctype} {f.name}[{f.count}];"
    return f"    {ctype} {f.name};"


def render_abi_check_c(bpf_spec: dict[str, Any], native_spec: dict[str, Any]) -> str:
    """Emit standalone C11 compile-time size & offset verification unit."""
    bpf_layouts = compute_layouts(bpf_spec)
    native_layouts = compute_layouts(native_spec)
    lines: list[str] = [
        "/* SPDX-License-Identifier: GPL-2.0-only */",
        "/* AUTO-GENERATED by HearthAV/tools/hearth_contracts.py --generate. Do not edit. */",
        "#include <stddef.h>",
        "#include <stdint.h>",
        "",
        "/* Include live native C11 headers directly (zero mock structs). */",
        '#include "../../native/hearthshell/hs_atlas.h"',
        '#include "../../native/hearthshell/hs_confinement.h"',
        '#include "../../native/hearthshell/hs_lex_core.h"',
        '#include "../../native/immune/hi_core.h"',
        "",
        "/* --- Native C11/Python FFI size and field-offset assertions --- */",
    ]
    for sl in native_layouts.values():
        lines.append(
            f'_Static_assert(sizeof({sl.c_type}) == {sl.size}U, "{sl.name} size mismatch");'
        )
        for f in sl.fields:
            lines.append(
                f'_Static_assert(offsetof({sl.c_type}, {f.name}) == {f.offset}U, '
                f'"{sl.name}.{f.name} offset mismatch");'
            )

    lines.extend([
        "",
        "/* --- Active-core eBPF contract mirror structs (LP64 x86_64) --- */",
    ])
    map_wire = bpf_spec.get("map_wire_structs", [])
    all_bpf_layouts = dict(bpf_layouts)
    if map_wire:
        all_bpf_layouts.update(compute_layouts({"structs": map_wire}))
    for sl in all_bpf_layouts.values():
        c_tag = f"hc_{sl.name}"
        attr = " __attribute__((packed))" if sl.packed else ""
        lines.append(f"struct {c_tag} {{")
        for f in sl.fields:
            if f.type_name in PRIMITIVE_TYPES:
                ctype = PRIMITIVE_TYPES[f.type_name][2]
            else:
                ctype = f"struct hc_{f.type_name}"
            if f.count > 1:
                lines.append(f"    {ctype} {f.name}[{f.count}];")
            else:
                lines.append(f"    {ctype} {f.name};")
        lines.append(f"}}{attr};")
        lines.append(
            f'_Static_assert(sizeof(struct {c_tag}) == {sl.size}U, '
            f'"{sl.name} contract size mismatch");'
        )
        for f in sl.fields:
            lines.append(
                f'_Static_assert(offsetof(struct {c_tag}, {f.name}) == {f.offset}U, '
                f'"{sl.name}.{f.name} contract offset mismatch");'
            )
    lines.append("")
    return "\n".join(lines)


def _rust_type_for(f: FieldLayout, layouts: dict[str, StructLayout]) -> str:
    if f.type_name in PRIMITIVE_TYPES:
        base = PRIMITIVE_TYPES[f.type_name][3]
    else:
        base = layouts[f.type_name].rust_name
    if f.count > 1:
        return f"[{base}; {f.count}]"
    return base


def _rust_ident(name: str) -> str:
    if name in ("type", "match", "ref", "mod", "in", "fn", "loop"):
        return f"r#{name}"
    return name


def render_rust_contracts(bpf_spec: dict[str, Any]) -> str:
    """Emit zero-unsafe, zero-warning Rust repr(C) contract module."""
    layouts = compute_layouts(bpf_spec)
    lines: list[str] = [
        "// SPDX-License-Identifier: GPL-2.0-only",
        "//! AUTO-GENERATED by `HearthAV/tools/hearth_contracts.py --generate`. Do not edit.",
        "//!",
        "//! Single-source `#[repr(C)]` LP64 wire-layout mirrors and compile-time",
        "//! `size_of` / `offset_of!` assertions for every active-core eBPF contract struct.",
        "",
    ]
    for sl in layouts.values():
        rname = sl.rust_name
        packed_attr = "#[repr(C, packed)]" if sl.packed else "#[repr(C)]"
        lines.extend([
            f"/// {sl.doc}",
            "///",
            f"/// C type: `{sl.c_type}` ({sl.size} bytes, align {sl.align}).",
            f"/// Source header: `{sl.header}`.",
            packed_attr,
            "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
            f"pub struct {rname} {{",
        ])
        for f in sl.fields:
            rfield = _rust_ident(f.name)
            rtype = _rust_type_for(f, layouts)
            be_note = " Big-endian network byte order (`__be16`)." if f.type_name == "be16" else ""
            lines.append(
                f"    /// Field `{f.name}` at byte offset `{f.offset}` (`{f.size}` bytes).{be_note}"
            )
            lines.append(f"    pub {rfield}: {rtype},")
        lines.append("}")
        lines.append(
            f"const _: () = assert!(core::mem::size_of::<{rname}>() == {sl.size});"
        )
        for f in sl.fields:
            rfield = _rust_ident(f.name)
            lines.append(
                f"const _: () = assert!(core::mem::offset_of!({rname}, {rfield}) == {f.offset});"
            )
        lines.append("")

    lines.extend([
        "#[cfg(test)]",
        "mod tests {",
        "    use super::*;",
        "",
        "    #[test]",
        "    fn contract_sizes_and_offsets_match_spec() {",
    ])
    for sl in layouts.values():
        lines.append(
            f"        assert_eq!(core::mem::size_of::<{sl.rust_name}>(), {sl.size});"
        )
    lines.extend([
        "        // Verify v1 sensor prefix invariant inside unified v2 frame.",
        "        assert_eq!(core::mem::offset_of!(Frame, generation), core::mem::size_of::<SensorEvent>());",
        "    }",
        "}",
        "",
    ])
    return "\n".join(lines)


def render_py_ffi_manifest(native_spec: dict[str, Any]) -> str:
    """Emit JSON manifest mapping Python modules to expected ctypes/struct sizes."""
    layouts = compute_layouts(native_spec)
    modules: dict[str, dict[str, Any]] = {}
    for entry in native_spec.get("structs", []):
        name = str(entry["name"])
        sl = layouts[name]
        pb = entry.get("py_binding")
        if isinstance(pb, dict):
            mod = str(pb["module"])
            bucket = modules.setdefault(mod, {"ctypes_structures": {}, "struct_formats": {}})
            bucket["ctypes_structures"][str(pb["class"])] = {
                "c_struct": name,
                "expected_size": sl.size,
                "required_guard": bool(pb.get("required_guard", True)),
                "offsets": {f.name: f.offset for f in sl.fields},
            }
        sb = entry.get("py_struct_binding")
        if isinstance(sb, dict):
            mod = str(sb["module"])
            bucket = modules.setdefault(mod, {"ctypes_structures": {}, "struct_formats": {}})
            bucket["struct_formats"][str(sb["format_const"])] = {
                "c_struct": name,
                "expected_size": sl.size,
                "required_guard": bool(sb.get("required_guard", True)),
            }
    payload = {
        "schema_version": 1,
        "generated_by": "HearthAV/tools/hearth_contracts.py --generate",
        "abi": str(native_spec.get("abi", "LP64-x86_64")),
        "modules": {k: modules[k] for k in sorted(modules)},
    }
    return json.dumps(payload, indent=2) + "\n"


def _output_paths(repo_root: Path) -> dict[str, Path]:
    return {
        "abi_check_c": repo_root / "HearthAV" / "contracts" / "generated" / "abi_check.c",
        "py_ffi_manifest": repo_root / "HearthAV" / "contracts" / "generated" / "py_ffi_manifest.json",
        "rust_contracts": repo_root / "HearthAV" / "core" / "crates" / "hearth-abi" / "src" / "contracts.rs",
    }


def generate_all(repo_root: Path) -> dict[str, Path]:
    """Generate all contract outputs into the repository."""
    bpf_spec, native_spec, _ = load_specs(repo_root)
    paths = _output_paths(repo_root)
    rendered = {
        "abi_check_c": render_abi_check_c(bpf_spec, native_spec),
        "py_ffi_manifest": render_py_ffi_manifest(native_spec),
        "rust_contracts": render_rust_contracts(bpf_spec),
    }
    for key, out_path in paths.items():
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered[key], encoding="utf-8")
    return paths


def check_generated_parity(repo_root: Path) -> None:
    """Verify committed generated artifacts match freshly rendered output byte-for-byte."""
    bpf_spec, native_spec, _ = load_specs(repo_root)
    paths = _output_paths(repo_root)
    expected = {
        "abi_check_c": render_abi_check_c(bpf_spec, native_spec),
        "py_ffi_manifest": render_py_ffi_manifest(native_spec),
        "rust_contracts": render_rust_contracts(bpf_spec),
    }
    for key, out_path in paths.items():
        if not out_path.is_file():
            raise ContractError(f"Generated artifact missing: {out_path} (run --generate)")
        actual = out_path.read_text(encoding="utf-8")
        if actual != expected[key]:
            raise ContractError(f"Generated artifact drift detected: {out_path} (run --generate)")


def _extract_int_constants(tree: ast.Module) -> dict[str, int]:
    consts: dict[str, int] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Constant) and type(node.value.value) is int:
                consts[node.targets[0].id] = node.value.value
    return consts


def _extract_str_constants(tree: ast.Module) -> dict[str, str]:
    consts: dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                consts[node.targets[0].id] = node.value.value
    return consts


_ALLOWED_CTYPES_FOR_PRIMITIVE: dict[str, set[str]] = {
    "u8": {"c_uint8", "c_ubyte"},
    "i8": {"c_int8", "c_byte"},
    "char": {"c_char", "c_uint8", "c_ubyte", "c_int8", "c_byte"},
    "u16": {"c_uint16"},
    "be16": {"c_uint16"},
    "i16": {"c_int16"},
    "u32": {"c_uint32", "c_uint"},
    "be32": {"c_uint32", "c_uint"},
    "i32": {"c_int32", "c_int"},
    "u64": {"c_uint64"},
    "be64": {"c_uint64"},
    "i64": {"c_int64"},
    "usize": {"c_size_t"},
    "ptr": {"c_void_p", "c_char_p"},
}
_ALLOWED_GUARD_EXCS = {"ImportError", "RuntimeError", "ValueError"}


def _eval_ctypes_field_spec(
    node: ast.expr,
    int_consts: dict[str, int],
    struct_layouts: dict[str, tuple[int, int]],
) -> tuple[int, int, str, int]:
    """Return ``(size, align, base_type_name, count)`` for a ctypes ``_fields_`` type expression."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mult):
        esize, ealign, base_name, ecount = _eval_ctypes_field_spec(node.left, int_consts, struct_layouts)
        if ecount != 1:
            raise ContractError(f"Unsupported nested ctypes array expression: {ast.dump(node)}")
        if isinstance(node.right, ast.Constant) and type(node.right.value) is int:
            cnt = node.right.value
        elif isinstance(node.right, ast.Name) and node.right.id in int_consts:
            cnt = int_consts[node.right.id]
        else:
            raise ContractError(f"Unsupported ctypes array length expression: {ast.dump(node.right)}")
        return esize * cnt, ealign, base_name, cnt
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "ctypes":
        if node.attr in CTYPES_SIZES:
            sz, al = CTYPES_SIZES[node.attr]
            return sz, al, node.attr, 1
        raise ContractError(f"Unsupported ctypes type: ctypes.{node.attr}")
    if isinstance(node, ast.Name) and node.id in struct_layouts:
        sz, al = struct_layouts[node.id]
        return sz, al, node.id, 1
    raise ContractError(f"Unsupported ctypes field type expression: {ast.dump(node)}")


def _is_valid_guard_raise(stmt: ast.If) -> bool:
    """Require an explicit ``raise ImportError|RuntimeError|ValueError`` body (no ``pass``)."""
    if not stmt.body or not isinstance(stmt.body[0], ast.Raise):
        return False
    exc = stmt.body[0].exc
    if isinstance(exc, ast.Call):
        fn = exc.func
        return isinstance(fn, ast.Name) and fn.id in _ALLOWED_GUARD_EXCS
    return isinstance(exc, ast.Name) and exc.id in _ALLOWED_GUARD_EXCS


def _extract_ctypes_sizeof_guards(tree: ast.Module, target_kind: str) -> dict[str, list[int]]:
    """Collect verified top-level ``if sizeof/calcsize != N: raise ...`` guards; reject ``assert``/no-op."""
    guards: dict[str, list[int]] = {}

    def _is_target_call(call: ast.expr) -> str | None:
        if not isinstance(call, ast.Call) or len(call.args) != 1:
            return None
        fn = call.func
        if target_kind == "ctypes":
            ok = isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "ctypes" and fn.attr == "sizeof"
        else:
            ok = isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id == "struct" and fn.attr == "calcsize"
        if not ok:
            return None
        arg = call.args[0]
        return arg.id if isinstance(arg, ast.Name) else None

    for node in ast.walk(tree):
        if isinstance(node, ast.Assert) and isinstance(node.test, ast.Compare):
            if _is_target_call(node.test.left) is not None or any(
                _is_target_call(c) is not None for c in node.test.comparators
            ):
                raise ContractError(
                    f"Insecure assert-based {target_kind} size guard rejected (stripped by python -O)"
                )

    for node in tree.body:
        if not isinstance(node, ast.If):
            continue
        test = node.test
        if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
            continue
        op = test.ops[0]
        if not isinstance(op, (ast.Eq, ast.NotEq)):
            continue
        name = _is_target_call(test.left)
        comp = test.comparators[0]
        if name is None or not isinstance(comp, ast.Constant) or type(comp.value) is not int:
            continue
        if isinstance(op, ast.NotEq):
            if not _is_valid_guard_raise(node):
                raise ContractError(
                    f"No-op or non-raising {target_kind} size guard for {name} (must raise ImportError/RuntimeError/ValueError)"
                )
            guards.setdefault(name, []).append(comp.value)
        elif isinstance(op, ast.Eq):
            if not node.orelse or not isinstance(node.orelse[0], ast.Raise):
                raise ContractError(f"Ineffective == size guard for {name} (missing else: raise)")
            guards.setdefault(name, []).append(comp.value)
    return guards


def _verify_ctypes_class(
    cls_node: ast.ClassDef,
    sl: StructLayout,
    module_rel: str,
    int_consts: dict[str, int],
    local_classes: dict[str, tuple[int, int]],
    class_to_c_name: dict[str, str],
) -> tuple[int, int]:
    """Validate ``_pack_``, field names, order, types, offsets, and total size of a ctypes class."""
    fields_expr = None
    pack_val: int | None = None
    for stmt in cls_node.body:
        if not isinstance(stmt, ast.Assign):
            continue
        for tgt in stmt.targets:
            if not isinstance(tgt, ast.Name):
                continue
            if tgt.id == "_fields_":
                fields_expr = stmt.value
            elif tgt.id == "_pack_":
                if not isinstance(stmt.value, ast.Constant) or type(stmt.value.value) is not int:
                    raise ContractError(f"Non-literal _pack_ in {module_rel}:{cls_node.name}")
                pack_val = stmt.value.value
    if sl.packed:
        if pack_val != 1:
            raise ContractError(f"{module_rel}:{cls_node.name}: expected _pack_ = 1 for packed struct {sl.name}")
    elif pack_val is not None:
        raise ContractError(f"{module_rel}:{cls_node.name}: unexpected _pack_ = {pack_val} for unpacked struct {sl.name}")

    if not isinstance(fields_expr, (ast.List, ast.Tuple)):
        raise ContractError(f"{cls_node.name}._fields_ missing or non-literal in {module_rel}")
    if len(fields_expr.elts) != len(sl.fields):
        raise ContractError(
            f"Python ctypes field count drift in {module_rel}:{cls_node.name}: "
            f"got {len(fields_expr.elts)}, contract expects {len(sl.fields)}"
        )

    offset = 0
    max_align = 1
    for elt, fl in zip(fields_expr.elts, sl.fields):
        if not isinstance(elt, (ast.Tuple, ast.List)) or len(elt.elts) != 2:
            raise ContractError(f"Unsupported _fields_ entry in {cls_node.name}")
        if not isinstance(elt.elts[0], ast.Constant) or not isinstance(elt.elts[0].value, str):
            raise ContractError(f"Non-literal field name in {cls_node.name}")
        py_name = elt.elts[0].value
        if py_name != fl.name:
            raise ContractError(
                f"Python ctypes field order/name drift in {module_rel}:{cls_node.name}: "
                f"got '{py_name}' at offset {fl.offset}, contract expects '{fl.name}'"
            )
        esize, ealign, base_type, cnt = _eval_ctypes_field_spec(elt.elts[1], int_consts, local_classes)
        if cnt != fl.count:
            raise ContractError(
                f"Python ctypes array count drift in {module_rel}:{cls_node.name}.{py_name}: "
                f"got {cnt}, contract expects {fl.count}"
            )
        if fl.type_name in _ALLOWED_CTYPES_FOR_PRIMITIVE:
            if base_type not in _ALLOWED_CTYPES_FOR_PRIMITIVE[fl.type_name]:
                raise ContractError(
                    f"Python ctypes field type drift in {module_rel}:{cls_node.name}.{py_name}: "
                    f"got {base_type}, contract expects {fl.type_name}"
                )
        elif class_to_c_name.get(base_type) != fl.type_name:
            raise ContractError(
                f"Python ctypes nested struct drift in {module_rel}:{cls_node.name}.{py_name}: "
                f"got {base_type}, contract expects {fl.type_name}"
            )
        f_align = 1 if sl.packed else ealign
        aligned_off = _align_up(offset, f_align)
        if aligned_off != fl.offset or esize != fl.size:
            raise ContractError(
                f"Python ctypes offset/size drift in {module_rel}:{cls_node.name}.{py_name}: "
                f"got off={aligned_off} sz={esize}, contract expects off={fl.offset} sz={fl.size}"
            )
        offset = aligned_off + esize
        max_align = max(max_align, f_align)

    size = _align_up(offset, 1 if sl.packed else max_align)
    if size != sl.size:
        raise ContractError(
            f"Python ctypes layout drift in {module_rel}:{cls_node.name}: "
            f"computed {size} bytes, contract expects {sl.size}"
        )
    return size, max_align


def check_python_ffi(repo_root: Path, native_spec: dict[str, Any]) -> int:
    """Validate live Python ctypes.Structure layouts, struct formats, and size guards."""
    layouts = compute_layouts(native_spec)
    checked = 0
    file_cache: dict[Path, ast.Module] = {}
    computed_classes: dict[tuple[Path, str], tuple[int, int]] = {}
    class_to_c_name: dict[str, str] = {}

    def _get_tree(rel: str) -> tuple[Path, ast.Module]:
        path = repo_root / rel
        if path not in file_cache:
            if not path.is_file():
                raise ContractError(f"Python FFI file missing: {path}")
            file_cache[path] = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        return path, file_cache[path]

    for entry in native_spec.get("structs", []):
        name = str(entry["name"])
        sl = layouts[name]
        pb = entry.get("py_binding")
        if isinstance(pb, dict):
            path, tree = _get_tree(str(pb["module"]))
            cls_name = str(pb["class"])
            int_consts = _extract_int_constants(tree)
            local_classes = {k[1]: v for k, v in computed_classes.items() if k[0] == path}
            cls_node = next(
                (n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls_name),
                None,
            )
            if cls_node is None:
                raise ContractError(f"Missing ctypes.Structure class {cls_name} in {pb['module']}")
            size, max_align = _verify_ctypes_class(
                cls_node, sl, str(pb["module"]), int_consts, local_classes, class_to_c_name,
            )
            computed_classes[(path, cls_name)] = (size, max_align)
            class_to_c_name[cls_name] = name
            guards = _extract_ctypes_sizeof_guards(tree, "ctypes")
            cls_guards = guards.get(cls_name, [])
            for val in cls_guards:
                if val != sl.size:
                    raise ContractError(
                        f"Wrong ctypes.sizeof({cls_name}) guard in {pb['module']}: "
                        f"found {val}, contract expects {sl.size}"
                    )
            if bool(pb.get("required_guard", True)) and not cls_guards:
                raise ContractError(
                    f"Missing ctypes.sizeof({cls_name}) != {sl.size} raise guard in {pb['module']}"
                )
            checked += 1

        sb = entry.get("py_struct_binding")
        if isinstance(sb, dict):
            path, tree = _get_tree(str(sb["module"]))
            fmt_name = str(sb["format_const"])
            str_consts = _extract_str_constants(tree)
            if fmt_name not in str_consts:
                raise ContractError(f"Missing struct format constant {fmt_name} in {sb['module']}")
            fmt = str_consts[fmt_name]
            calc = struct.calcsize(fmt)
            if calc != sl.size:
                raise ContractError(
                    f"Python struct format drift in {sb['module']}:{fmt_name}: "
                    f"calcsize({fmt!r}) == {calc}, contract expects {sl.size}"
                )
            guards = _extract_ctypes_sizeof_guards(tree, "struct")
            fmt_guards = guards.get(fmt_name, [])
            for val in fmt_guards:
                if val != sl.size:
                    raise ContractError(
                        f"Wrong struct.calcsize({fmt_name}) guard in {sb['module']}: "
                        f"found {val}, contract expects {sl.size}"
                    )
            if bool(sb.get("required_guard", True)) and not fmt_guards:
                raise ContractError(
                    f"Missing struct.calcsize({fmt_name}) == {sl.size} guard in {sb['module']}"
                )
            checked += 1
    return checked


def _parse_rust_enum(text: str, enum_name: str) -> tuple[dict[str, int], dict[str, str]]:
    m_enum = re.search(rf"pub\s+enum\s+{re.escape(enum_name)}\s*\{{([^}}]+)\}}", text)
    if not m_enum:
        raise ContractError(f"Rust enum {enum_name} not found")
    variants: dict[str, int] = {}
    for line in m_enum.group(1).splitlines():
        clean = line.split("//", 1)[0].strip().rstrip(",")
        if not clean:
            continue
        m_var = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)$", clean)
        if not m_var:
            raise ContractError(f"Unexpected variant syntax in {enum_name}: {clean}")
        variants[m_var.group(1)] = int(m_var.group(2))

    # Extract wire strings from `impl <EnumName> { ... pub const fn as_str ... match self { ... } }`
    m_impl = re.search(
        rf"impl\s+{re.escape(enum_name)}\s*\{{[\s\S]*?fn\s+as_str[\s\S]*?match\s+self\s*\{{([^}}]+)\}}",
        text,
    )
    if not m_impl:
        raise ContractError(f"Rust {enum_name}::as_str not found")
    wires: dict[str, str] = {}
    for m_arm in re.finditer(r'Self::([A-Za-z_][A-Za-z0-9_]*)\s*=>\s*"([^"]+)"', m_impl.group(1)):
        wires[m_arm.group(1)] = m_arm.group(2)
    return variants, wires


def _extract_py_string_collection(tree: ast.Module, const_name: str) -> set[str]:
    str_consts = _extract_str_constants(tree)
    for node in tree.body:
        target_name: str | None = None
        value: ast.expr | None = None
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name, value = node.target.id, node.value
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            target_name, value = node.targets[0].id, node.value
        if target_name != const_name or value is None:
            continue
        container: ast.expr = value
        if isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in ("frozenset", "set", "tuple") and len(value.args) == 1:
            container = value.args[0]
        if not isinstance(container, (ast.Tuple, ast.List, ast.Set)):
            raise ContractError(f"Unsupported collection for {const_name}")
        out: set[str] = set()
        for elt in container.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                out.add(elt.value)
            elif isinstance(elt, ast.Name) and elt.id in str_consts:
                out.add(str_consts[elt.id])
            else:
                raise ContractError(f"Non-literal element in {const_name}")
        return out
    raise ContractError(f"Python constant {const_name} not found")


def _extract_py_dict_keys(tree: ast.Module, var_name: str) -> dict[str, Any]:
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id == var_name:
            val = node.value
            if isinstance(val, ast.Call) and isinstance(val.func, ast.Name) and val.func.id == "dict":
                result: dict[str, Any] = {}
                for kw in val.keywords:
                    if kw.arg is None:
                        raise ContractError(f"Unsupported **kwargs in {var_name}")
                    result[kw.arg] = ast.literal_eval(kw.value)
                return result
            if isinstance(val, ast.Dict):
                return ast.literal_eval(val)
    raise ContractError(f"Python dict constant {var_name} not found")


def _py_string_literals(text: str) -> set[str]:
    """Collect string literal values from Python source, ignoring comments completely."""
    lits: set[str] = set()
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type != tokenize.STRING:
                continue
            try:
                val = ast.literal_eval(tok.string)
            except (SyntaxError, ValueError):
                continue
            if isinstance(val, str):
                lits.add(val)
    except (tokenize.TokenError, IndentationError):
        pass
    return lits


def _strip_c_comments_keep_strings(text: str) -> str:
    """Strip C line/block comments in O(n) while keeping string and char literals intact."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch in ('"', "'"):
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == ch:
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue
        if ch == "/" and nxt == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
            continue
        if ch == "/" and nxt == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                out.append("\n" * text[i:].count("\n"))
                break
            out.append("\n" * text[i:end + 2].count("\n"))
            i = end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_rust_comments_only(text: str) -> str:
    """Strip Rust line/block comments while preserving string literals and code structure."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            end = text.find("\n", i + 2)
            if end == -1:
                break
            out.append("\n")
            i = end + 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                elif text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    if text[j] == "\n":
                        out.append("\n")
                    j += 1
            i = j
            continue
        if ch == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
            continue
        if ch == "'":
            if i + 2 < n and text[i + 1] == "\\":
                end = text.find("'", i + 2)
                if end != -1 and end - i <= 10:
                    out.append(text[i:end + 1])
                    i = end + 1
                    continue
            elif i + 2 < n and text[i + 2] == "'":
                out.append(text[i:i + 3])
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _rust_string_literals(text: str) -> set[str]:
    """Collect active string literal contents from Rust source (ignoring comments & dead const _*)."""
    clean = _strip_rust_comments_only(text)
    clean = re.sub(
        r'(?:#\[[^\]]*allow\s*\([^)]*dead_code[^)]*\)[^\]]*\]\s*)?(?:pub(?:\([^)]*\))?\s+)?const\s+_[A-Za-z0-9_]*\s*:[^=]+=\s*"[^"]*"\s*;',
        "",
        clean,
    )
    return set(re.findall(r'"((?:\\.|[^"\\])*)"', clean))


def _rust_json_key_literals(text: str) -> set[str]:
    """Collect Rust wire key literals used in serialization context (``"key":`` or active calls)."""
    clean = _strip_rust_comments_only(text)
    clean = re.sub(
        r'(?:#\[[^\]]*allow\s*\([^)]*dead_code[^)]*\)[^\]]*\]\s*)?(?:pub(?:\([^)]*\))?\s+)?const\s+_[A-Za-z0-9_]*\s*:[^=]+=\s*"[^"]*"\s*;',
        "",
        clean,
    )
    return set(re.findall(r'"((?:\\.|[^"\\])*)"\s*:', clean))


def _desktop_frame_fields(tree: ast.Module) -> dict[str, ast.expr]:
    """Require a single explicit field allowlist at the encoder boundary."""
    encoders = [
        node for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "_mesh_obs_payload"
    ]
    if len(encoders) != 1:
        raise ContractError("mesh-obs encoder missing or ambiguous")
    # Validate the mapping between the checked table and the emitted fields.
    # A swapped lookup or unpacking leaves both declarations valid on its own.
    expected = ast.parse(
        "pair = _DESKTOP_OBSERVATIONS.get((obs.plane, obs.tactic))\n"
        "plane, tactic = pair"
    ).body
    bindings = {"pair", "plane", "tactic"}
    assignments = [
        statement for statement in encoders[0].body
        if any(isinstance(n, ast.Name) and n.id in bindings and isinstance(n.ctx, ast.Store)
               for n in ast.walk(statement))
    ]
    if list(map(ast.dump, assignments)) != list(map(ast.dump, expected)):
        raise ContractError("mesh-obs plane/tactic binding drift")
    returns = [node.value for node in ast.walk(encoders[0]) if isinstance(node, ast.Return)]
    frames = [value for value in returns if isinstance(value, ast.Dict)]
    if len(frames) != 1 or any(
        value is not None and not isinstance(value, ast.Dict)
        and not (isinstance(value, ast.Constant) and value.value is None)
        for value in returns
    ):
        raise ContractError("mesh-obs encoder must return one literal frame")
    fields: dict[str, ast.expr] = {}
    for key, value in zip(frames[0].keys, frames[0].values):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str) or key.value in fields:
            raise ContractError("mesh-obs dynamic or duplicate desktop field")
        fields[key.value] = value
    return fields


def check_mesh_observation(repo_root: Path, ipc_spec: dict[str, Any]) -> None:
    """Match the actual desktop subset to MeshObsFrame, its tag and both limits."""
    spec = ipc_spec["protocols"].get("mesh-obs")
    if not spec or spec.get("transport") != "wall-cues":
        raise ContractError("mesh-obs transport missing or changed")
    tree = ast.parse((repo_root / spec["python_source"]).read_text(encoding="utf-8"))
    rust = _strip_rust_comments_only((repo_root / spec["rust_source"]).read_text(encoding="utf-8"))
    limit = re.search(r"\bconst\s+MAX_MESH_OBS_BYTES\s*:\s*usize\s*=\s*(\d+)\s*;", rust)
    if not limit or not (
        int(limit[1]) == spec["max_bytes"] == ipc_spec["protocols"]["wall-cues"]["max_bytes"]
        == _extract_int_constants(tree).get("_WALL_CUE_MAX_BYTES")
    ):
        raise ContractError("mesh-obs byte limit drift")
    frame = re.search(r"\bstruct\s+MeshObsFrame\s*\{([^}]+)\}", rust)
    if not frame:
        raise ContractError("mesh-obs missing Rust decoder")
    if re.search(r"#\s*\[\s*serde\s*\([^)]*\brename", frame[1]):
        raise ContractError("mesh-obs Rust decoder must not rename wire fields")
    rust_fields = dict(re.findall(r"\b(\w+)\s*:\s*(\w+)\s*,", frame[1]))
    fields = _desktop_frame_fields(tree)
    if set(fields) != set(spec["desktop_fields"]):
        raise ContractError(f"mesh-obs desktop fields drift: {sorted(fields)}")
    for name, kind in spec["desktop_fields"].items():
        if rust_fields.get(name) != kind:
            raise ContractError(f"mesh-obs Rust field {name} must have type {kind}")
    rust_tag = re.search(r'if\s+f\.type_tag\s*!=\s*"([^"]+)"', rust)
    tag = fields.get("type_tag")
    if not rust_tag or not isinstance(tag, ast.Constant) or not tag.value == rust_tag[1] == spec["type_tag"]:
        raise ContractError("mesh-obs type tag drift")
    codes = {
        name: {v["wire"]: v["value"] for v in ipc_spec["enums"][name]["variants"]}
        for name in ("Plane", "Tactic")
    }
    try:
        expected = {
            (p, t): (codes["Plane"][p], codes["Tactic"][t]) for p, t in spec["desktop_pairs"]
        }
        table = _extract_py_dict_keys(tree, "_DESKTOP_OBSERVATIONS")
    except (KeyError, ValueError, TypeError) as error:
        raise ContractError(f"mesh-obs malformed plane/tactic table: {error}") from error
    if table != expected or not all(
        type(value) is int for pair in table.values() for value in pair
    ):
        raise ContractError("mesh-obs plane/tactic table drift")
    for name in ("plane", "tactic"):
        if not isinstance(fields[name], ast.Name) or fields[name].id != name:
            raise ContractError(f"mesh-obs expected numeric {name} from desktop table")
    for name in ("artifact_ino", "peer_hash", "cause_key"):
        if ast.dump(fields[name]) != ast.dump(ast.parse(f"obs.{name}", mode="eval").body):
            raise ContractError(f"mesh-obs expected original {name} token")
    physical = fields["independent_physical"]
    if not isinstance(physical, ast.Constant) or physical.value is not True:
        raise ContractError("mesh-obs physical evidence flag drift")


def check_ipc_protocols(repo_root: Path, ipc_spec: dict[str, Any]) -> None:
    """Verify Rust/Python IPC enum parity, alerts-v3 keys, wall-cues keys, and preferences keys."""
    # 1. Enum parity (CueKind, Plane, Tactic)
    for enum_name, es in ipc_spec.get("enums", {}).items():
        rust_text = (repo_root / es["rust_source"]).read_text(encoding="utf-8")
        py_tree = ast.parse((repo_root / es["python_source"]).read_text(encoding="utf-8"))
        rust_vals, rust_wires = _parse_rust_enum(rust_text, enum_name)
        py_wires = _extract_py_string_collection(py_tree, es["python_constant"])

        spec_vals = {v["rust"]: int(v["value"]) for v in es["variants"]}
        spec_wires_by_rust = {v["rust"]: v["wire"] for v in es["variants"]}
        spec_wires = set(spec_wires_by_rust.values())

        if rust_vals != spec_vals:
            raise ContractError(
                f"Rust enum {enum_name} variants drift: live={rust_vals}, spec={spec_vals}"
            )
        if rust_wires != spec_wires_by_rust:
            raise ContractError(
                f"Rust enum {enum_name} wire strings drift: live={rust_wires}, spec={spec_wires_by_rust}"
            )
        if py_wires != spec_wires:
            raise ContractError(
                f"Python {es['python_constant']} drift for {enum_name}: live={sorted(py_wires)}, spec={sorted(spec_wires)}"
            )

    # 2. alerts-v3 keys (comment-stripped string literal sets / Rust serialization keys)
    av3 = ipc_spec["protocols"]["alerts-v3"]
    py_alerts_lits = _py_string_literals((repo_root / av3["python_source"]).read_text(encoding="utf-8"))
    for k in av3["defense_report_keys"] + av3["notices_keys"] + av3["wall_required_keys"] + av3["gate_required_keys"]:
        if k not in py_alerts_lits:
            raise ContractError(f"alerts-v3 key '{k}' missing in {av3['python_source']}")
    defenses_rs = (repo_root / "HearthAV/core/bins/hearthd/src/defenses.rs").read_text(encoding="utf-8")
    defenses_lits = _rust_json_key_literals(defenses_rs)
    for k in av3["defense_report_keys"] + av3["notices_keys"]:
        if k not in defenses_lits:
            raise ContractError(f"alerts-v3 key '{k}' missing in defenses.rs")
    srv_max = int(av3.get("server_max_bytes", 32768))
    if f"MAX_ALERTS_V3_BYTES: usize = {srv_max}" not in defenses_rs:
        raise ContractError(f"alerts-v3 server_max_bytes={srv_max} drift in defenses.rs")
    ctl_def_rs = (repo_root / "HearthAV/core/bins/hearth-ctl/src/defenses.rs").read_text(encoding="utf-8")
    if f"buf.len() > {srv_max}" not in ctl_def_rs or f"data.len() != {av3['packet_length']}" not in ctl_def_rs:
        raise ContractError("alerts-v3 packet_length/server_max_bytes drift in hearth-ctl/src/defenses.rs")
    wall_rs = (repo_root / "HearthAV/core/bins/hearthd/src/wall.rs").read_text(encoding="utf-8")
    wall_keys = _rust_json_key_literals(wall_rs)
    wall_lits = _rust_string_literals(wall_rs)
    for k in av3["wall_required_keys"]:
        if k not in wall_keys:
            raise ContractError(f"alerts-v3 wall key '{k}' missing in wall.rs")
    for m in av3["wall_modes"]:
        if m not in wall_lits:
            raise ContractError(f"alerts-v3 wall mode '{m}' missing in wall.rs")
    gate_rs = (repo_root / "HearthAV/core/bins/hearthd/src/gate.rs").read_text(encoding="utf-8")
    gate_lits = _rust_json_key_literals(gate_rs)
    gate_str_lits = _rust_string_literals(gate_rs)
    for k in av3["gate_required_keys"]:
        if k not in gate_lits:
            raise ContractError(f"alerts-v3 gate key '{k}' missing in gate.rs")
    for m in av3["gate_modes"]:
        if m not in gate_str_lits:
            raise ContractError(f"alerts-v3 gate mode '{m}' missing in gate.rs")

    # 2b. alerts / alerts-v2 4096 B cap & auxiliary endpoints
    for pname in ("alerts", "alerts-v2"):
        p_spec = ipc_spec["protocols"].get(pname)
        if not p_spec:
            continue
        p_max = int(p_spec["server_max_bytes"])
        srv_rs = (repo_root / p_spec["rust_source"]).read_text(encoding="utf-8")
        if f"raw.len() > {p_max}" not in srv_rs:
            raise ContractError(f"{pname} server_max_bytes={p_max} guard missing in {p_spec['rust_source']}")
    for pname in ("apps", "control", "feed", "gate"):
        p_spec = ipc_spec["protocols"].get(pname)
        if not p_spec:
            continue
        for rs_rel in p_spec.get("rust_sources", ()):
            if not (repo_root / rs_rel).is_file():
                raise ContractError(f"{pname} missing rust source {rs_rel}")

    # 3. wall-cues keys and kinds
    wc = ipc_spec["protocols"]["wall-cues"]
    py_bridge_lits = _py_string_literals((repo_root / wc["python_source"]).read_text(encoding="utf-8"))
    m_wc = re.search(r"struct\s+WallCueFrame\s*\{([^}]+)\}", wall_rs)
    if not m_wc:
        raise ContractError("Rust WallCueFrame struct not found in wall.rs")
    rust_wc_keys = set(re.findall(r"^\s*([a-z_][a-z0-9_]*)\s*:", m_wc.group(1), re.MULTILINE))
    spec_wc_keys = set(wc["frame_keys"])
    if rust_wc_keys != spec_wc_keys:
        raise ContractError(
            f"wall-cues Rust keys drift: live={sorted(rust_wc_keys)}, spec={sorted(spec_wc_keys)}"
        )
    for k in spec_wc_keys:
        if k not in py_bridge_lits:
            raise ContractError(f"wall-cues key '{k}' missing in {wc['python_source']}")
    py_rules_lits = _py_string_literals((repo_root / "HearthAV/src/monitoring/hearth_mesh_rules.py").read_text(encoding="utf-8"))
    for kind in wc["accepted_kinds"]:
        if kind not in wall_lits:
            raise ContractError(f"wall-cues accepted kind '{kind}' missing in wall.rs")
        if kind not in py_bridge_lits and f"cue.{kind}" not in py_rules_lits:
            raise ContractError(f"wall-cues accepted kind '{kind}' missing in Python bridge/rules")
    check_mesh_observation(repo_root, ipc_spec)

    # 4. preferences_store keys and choice values
    prefs = ipc_spec["preferences_store"]
    prefs_tree = ast.parse((repo_root / prefs["source"]).read_text(encoding="utf-8"))
    live_defaults = _extract_py_dict_keys(prefs_tree, "DEFAULTS")
    live_choices = _extract_py_dict_keys(prefs_tree, "CHOICES")
    spec_defaults = set(prefs["default_keys"])
    if set(live_defaults.keys()) != spec_defaults:
        raise ContractError(
            f"preferences_store DEFAULTS keys drift: "
            f"live={sorted(live_defaults.keys())}, spec={sorted(spec_defaults)}"
        )
    spec_choices = {k: tuple(v) for k, v in prefs["choice_keys"].items()}
    if live_choices != spec_choices:
        raise ContractError(
            f"preferences_store CHOICES drift: live={live_choices}, spec={spec_choices}"
        )


def _strip_c_comments_keep_lines(text: str) -> str:
    """Strip C comments and string/char literals in O(n) while keeping newlines & line numbers."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and text[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n and not (text[i] == "*" and i + 1 < n and text[i + 1] == "/"):
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                c = text[i]
                if c == "\\" and i + 1 < n:
                    out.append("\n" if text[i + 1] == "\n" else "  ")
                    i += 2
                    continue
                out.append("\n" if c == "\n" else " ")
                i += 1
                if c == quote:
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def check_bpf_hook_coverage(repo_root: Path, bpf_spec: dict[str, Any]) -> None:
    """Verify every live ``SEC("...")`` hook in ``HearthAV/core/bpf/`` is registered in ``bpf_abi.json``."""
    registered = set(bpf_spec.get("registered_bpf_hooks", []))
    if not registered:
        raise ContractError("registered_bpf_hooks must be non-empty")
    base = repo_root / "HearthAV" / "core" / "bpf"
    if not base.is_dir():
        raise ContractError(f"Missing active-core BPF directory: {base}")
    live: set[str] = set()
    sec_re = re.compile(r'\b(?:SEC|HOOK)\s*\(\s*"([^"]+)"\s*\)')
    for cpath in sorted(base.rglob("*.bpf.c")):
        if not cpath.is_file():
            continue
        rel = cpath.relative_to(repo_root).as_posix()
        txt = cpath.read_text(encoding="utf-8", errors="replace")
        no_comments = _strip_c_comments_keep_strings(txt)
        for m in sec_re.finditer(no_comments):
            sec = m.group(1)
            if sec in {".maps", "license"}:
                continue
            live.add(f"{rel}:{sec}")
    missing = sorted(live - registered)
    extra = sorted(registered - live)
    if missing or extra:
        raise ContractError(
            f"Active-core BPF SEC(...) hook coverage mismatch: unregistered={missing}, stale={extra}"
        )


def check_static_assert_coverage(
    repo_root: Path,
    bpf_spec: dict[str, Any],
    native_spec: dict[str, Any],
) -> dict[str, int]:
    """Audit live C _Static_assert sites against active-core contract registrations."""
    live_active: set[str] = set()
    live_legacy: set[str] = set()

    for rel_root in (*_ACTIVE_C_ROOTS, *_LEGACY_C_ROOTS):
        base = repo_root / rel_root
        if not base.is_dir():
            continue
        is_active = rel_root in _ACTIVE_C_ROOTS
        for cpath in sorted(base.rglob("*")):
            if cpath.suffix not in (".c", ".h") or not cpath.is_file():
                continue
            rel = cpath.relative_to(repo_root).as_posix()
            if "/tests/" in rel:
                continue
            stripped = _strip_c_comments_keep_lines(cpath.read_text(encoding="utf-8", errors="replace"))
            for lineno, line in enumerate(stripped.splitlines(), 1):
                for _ in re.finditer(r"\b_Static_assert\s*\(", line):
                    site_id = f"{rel}:{lineno}"
                    if is_active:
                        live_active.add(site_id)
                    else:
                        live_legacy.add(site_id)

    registered_active: set[str] = set()
    for spec in (bpf_spec, native_spec):
        for src in spec.get("static_assert_sources", []):
            registered_active.add(f"{src['file']}:{src['line']}")

    missing = sorted(live_active - registered_active)
    extra = sorted(registered_active - live_active)
    if missing or extra:
        raise ContractError(
            f"Active-core _Static_assert coverage mismatch: missing={missing}, stale={extra}"
        )

    total = len(live_active) + len(live_legacy)
    covered_active = len(live_active & registered_active)
    return {
        "overall_covered": covered_active,
        "overall_total": total,
        "active_core_covered": covered_active,
        "active_core_total": len(live_active),
        "legacy_excluded": len(live_legacy),
    }


def verify_c_compile(repo_root: Path) -> None:
    """Compile generated abi_check.c with strict C11 warnings-as-errors."""
    compiler = shutil.which("gcc") or shutil.which("clang")
    if compiler is None:
        raise ContractError("No C compiler (gcc/clang) found for --verify-c")
    abi_check = _output_paths(repo_root)["abi_check_c"]
    if not abi_check.is_file():
        raise ContractError(f"Missing {abi_check} (run --generate)")
    with tempfile.TemporaryDirectory() as tmpdir:
        obj = Path(tmpdir) / "abi_check.o"
        cmd = [
            compiler,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            str(abi_check),
            "-o",
            str(obj),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        if res.returncode != 0:
            raise ContractError(
                f"C11 ABI compilation failed:\n{res.stdout}\n{res.stderr}".strip()
            )


_C_TYPE_ALIASES: dict[str, str] = {
    "__u8": "u8", "uint8_t": "u8", "unsignedchar": "u8",
    "__s8": "i8", "int8_t": "i8", "char": "char",
    "__u16": "u16", "uint16_t": "u16", "__be16": "be16", "__le16": "u16",
    "__s16": "i16", "int16_t": "i16",
    "__u32": "u32", "uint32_t": "u32", "__be32": "u32", "__le32": "u32",
    "__s32": "i32", "int32_t": "i32", "int": "i32",
    "__u64": "u64", "uint64_t": "u64", "__be64": "u64", "__le64": "u64",
    "__s64": "i64", "int64_t": "i64", "size_t": "usize",
}


def _matching_brace(text: str, open_idx: int) -> int:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _extract_c_struct_body(body: str, tok: str) -> str | None:
    """Extract the inner `{ ... }` body of `struct <tok>` or `typedef struct ... { ... } <tok>;`."""
    m = re.search(rf"\bstruct\s+{re.escape(tok)}\s*\{{", body)
    if m is not None:
        end = _matching_brace(body, m.end() - 1)
        return body[m.end() : end] if end >= 0 else None
    for m2 in re.finditer(r"\btypedef\s+struct(?:\s+\w+)?\s*\{", body):
        end = _matching_brace(body, m2.end() - 1)
        if end < 0:
            continue
        if re.match(rf"\s*(?:__attribute__\s*\(\([^)]*\)\)\s*)?{re.escape(tok)}\s*;", body[end + 1 :]):
            return body[m2.end() : end]
    return None


def _parse_c_struct_fields(struct_body: str) -> list[tuple[str, str, int]]:
    """Parse C struct field declarations into `(name, norm_type, count)` tuples in order."""
    fields: list[tuple[str, str, int]] = []
    # Strip preprocessor lines inside struct bodies.
    cleaned = re.sub(r"(?m)^\s*#.*$", "", struct_body)
    for stmt in cleaned.split(";"):
        s = stmt.strip()
        if not s:
            continue
        # Remove inline qualifiers not affecting ABI layout.
        s = re.sub(r"\b(?:const|volatile)\b", "", s).strip()
        parts = s.split(",")
        first = parts[0].strip()
        m_first = re.match(r"^(.*?)(\*+)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[([^\]]+)\])?\s*$", first)
        if not m_first:
            continue
        base_raw = re.sub(r"\s+", " ", m_first.group(1)).strip()
        is_ptr = bool(m_first.group(2))
        if base_raw.startswith("struct "):
            base_norm = base_raw.split()[1]
        else:
            key = base_raw.replace(" ", "")
            base_norm = _C_TYPE_ALIASES.get(key, key)
        decls = [(m_first.group(2) or "", m_first.group(3), m_first.group(4))]
        for extra in parts[1:]:
            me = re.match(r"^\s*(\*+)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[([^\]]+)\])?\s*$", extra)
            if me:
                decls.append((me.group(1) or "", me.group(2), me.group(3)))
        for ptr_tok, fname, arr_raw in decls:
            ftype = "ptr" if (is_ptr or ptr_tok) else base_norm
            count = 1
            if arr_raw is not None:
                arr_s = arr_raw.strip()
                count = int(arr_s, 0) if re.match(r"^(?:0x[0-9a-fA-F]+|\d+)$", arr_s) else -1
            fields.append((fname, ftype, count))
    return fields


def _c_type_matches(live_type: str, spec_type: str) -> bool:
    if live_type == spec_type:
        return True
    if spec_type == "ptr" and live_type == "ptr":
        return True
    # Allow __u8/char alias only when exact match fails for char arrays? No, keep strict except uint8_t/u8.
    return False


def _verify_live_c_struct_fields(repo_root: Path, spec: dict[str, Any]) -> None:
    """Verify every contract struct's field names, order, types, and array dims in its live C header."""
    header_cache: dict[str, str] = {}
    entries = list(spec.get("structs", [])) + list(spec.get("map_wire_structs", []))
    for st in entries:
        hdr = st.get("header")
        if not isinstance(hdr, str) or not hdr:
            continue
        if hdr not in header_cache:
            hpath = repo_root / hdr
            if not hpath.is_file():
                raise ContractError(f"Missing live C header '{hdr}' for struct '{st.get('name')}'")
            header_cache[hdr] = _strip_c_comments_keep_strings(hpath.read_text(encoding="utf-8", errors="replace"))
        body = header_cache[hdr]
        c_type = str(st.get("c_type", "")).strip()
        tok = c_type.split()[-1] if c_type else str(st.get("name", ""))
        struct_body = _extract_c_struct_body(body, tok)
        if struct_body is None:
            raise ContractError(f"Contract struct '{c_type or tok}' definition not found in live header '{hdr}'")
        live_fields = _parse_c_struct_fields(struct_body)
        spec_fields = st.get("fields", [])
        if len(live_fields) != len(spec_fields):
            raise ContractError(
                f"Contract struct '{tok}' field count mismatch in '{hdr}': "
                f"live={len(live_fields)} ({[f[0] for f in live_fields]}), "
                f"spec={len(spec_fields)} ({[f.get('name') for f in spec_fields]})"
            )
        for idx, (live_f, spec_f) in enumerate(zip(live_fields, spec_fields)):
            lname, ltype, lcnt = live_f
            sname = str(spec_f.get("name", ""))
            stype = str(spec_f.get("type", ""))
            scnt = int(spec_f.get("count", 1))
            if lname != sname:
                raise ContractError(f"Contract struct '{tok}' field #{idx} name/order mismatch in '{hdr}': live={lname}, spec={sname}")
            if not _c_type_matches(ltype, stype):
                raise ContractError(f"Contract struct '{tok}.{sname}' type mismatch in '{hdr}': live={ltype}, spec={stype}")
            if lcnt != -1 and lcnt != scnt:
                raise ContractError(f"Contract struct '{tok}.{sname}' array count mismatch in '{hdr}': live={lcnt}, spec={scnt}")


def check_all(repo_root: Path | None = None, *, verify_c: bool = False) -> dict[str, Any]:
    """Run all contract checks and return a summary report dict."""
    root = REPO_ROOT_DEFAULT if repo_root is None else Path(repo_root).resolve()
    bpf_spec, native_spec, ipc_spec = load_specs(root)
    compute_layouts(bpf_spec)
    compute_layouts(native_spec)
    _verify_live_c_struct_fields(root, bpf_spec)
    _verify_live_c_struct_fields(root, native_spec)
    check_generated_parity(root)
    py_bindings_checked = check_python_ffi(root, native_spec)
    check_ipc_protocols(root, ipc_spec)
    coverage = check_static_assert_coverage(root, bpf_spec, native_spec)
    check_bpf_hook_coverage(root, bpf_spec)
    if verify_c:
        verify_c_compile(root)
    return {
        "ok": True,
        "bpf_structs": len(bpf_spec["structs"]),
        "native_structs": len(native_spec["structs"]),
        "py_bindings_checked": py_bindings_checked,
        "coverage": coverage,
        "c_verified": verify_c,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="HearthAV ABI & wire-protocol contract tool")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT_DEFAULT)
    parser.add_argument("--generate", action="store_true", help="Regenerate C/Rust/Python contract outputs")
    parser.add_argument("--check", action="store_true", help="Verify zero contract drift across C/Rust/Python")
    parser.add_argument("--verify-c", action="store_true", help="Compile abi_check.c with -std=c11 -Wall -Wextra -Werror")
    args = parser.parse_args(argv)

    root = args.repo_root.resolve()
    try:
        if args.generate:
            paths = generate_all(root)
            for key, path in paths.items():
                print(f"generated {key}: {path.relative_to(root)}")
        if args.check or args.verify_c or not args.generate:
            summary = check_all(root, verify_c=args.verify_c)
            cov = summary["coverage"]
            print(
                f"contracts OK: bpf_structs={summary['bpf_structs']} "
                f"native_structs={summary['native_structs']} "
                f"py_bindings={summary['py_bindings_checked']} "
                f"active_core={cov['active_core_covered']}/{cov['active_core_total']} "
                f"overall={cov['overall_covered']}/{cov['overall_total']} "
                f"c_verified={summary['c_verified']}"
            )
    except ContractError as exc:
        print(f"CONTRACT ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
