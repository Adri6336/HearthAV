# SPDX-License-Identifier: GPL-2.0-only
"""Read the Python source inventories of HearthAV's package builders without importing them."""
import ast
from pathlib import Path
import re


def _definitions(path: Path) -> dict[str, ast.AST]:
    result = {}
    for node in ast.parse(path.read_text(encoding="utf-8"), filename=str(path)).body:
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
            result[node.targets[0].id] = node.value
        elif isinstance(node, ast.FunctionDef):
            result[node.name] = node
    return result


def _string(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    raise ValueError(f"Expected a literal in package inventory at line {node.lineno}")


def _names(node: ast.AST, runtime=()) -> list[str]:
    if isinstance(node, ast.Name) and node.id == "RUNTIME":
        return list(runtime)
    if not isinstance(node, (ast.Tuple, ast.Set)):
        raise ValueError(f"Unsupported package inventory at line {node.lineno}")
    names = []
    for item in node.elts:
        if isinstance(item, ast.Starred) and ast.unparse(item.value) == "companion.RUNTIME":
            names.extend(runtime)
        else:
            names.append(_string(item))
    return names


def _resolve_source(root: Path, name: str) -> str:
    """Resolve a flat shipped filename to its repo-relative path under HearthAV/."""
    if (root / name).is_file():
        return name
    for prefix in ("packaging", "boot_rescue"):
        if (root / prefix / name).is_file():
            return f"{prefix}/{name}"
    src_dir = root / "src"
    if src_dir.is_dir():
        for sub in sorted(src_dir.iterdir()):
            if sub.is_dir() and (sub / name).is_file():
                return f"src/{sub.name}/{name}"
    return name


def _payload(root: Path, builder, destinations, runtime):
    """Read literal copyfile calls and the builders' 'for name in ...' copies."""
    roots = {
        "ROOT": "",
        "BOOT": "boot_rescue/offline_boot/",
        "boot": "boot_rescue/offline_boot/",
        "LIVE": "boot_rescue/rescue/",
    }
    loops = {call: loop.iter for loop in ast.walk(builder) if isinstance(loop, ast.For)
             for call in ast.walk(loop) if isinstance(call, ast.Call)}
    for call in ast.walk(builder):
        if not isinstance(call, ast.Call) or ast.unparse(call.func) != "shutil.copyfile":
            continue
        src, dst = call.args
        if not isinstance(dst, ast.BinOp) or ast.unparse(dst.left) not in destinations:
            continue
        folder = destinations[ast.unparse(dst.left)]
        if isinstance(dst.right, ast.Name):
            if isinstance(src, ast.Call) and isinstance(src.func, ast.Name) and src.func.id in {"_source_path", "source_path"}:
                prefix = ""
            else:
                source = src.left
                prefix = _string(source.right) + "/" if isinstance(source, ast.BinOp) else roots[source.id]
            for name in _names(loops[call], runtime):
                if name.endswith(".py"):
                    yield _resolve_source(root, prefix + name), folder / name
        elif _string(dst.right).endswith(".py"):
            if isinstance(src, ast.Call) and isinstance(src.func, ast.Name) and src.func.id in {"_source_path", "source_path"}:
                yield _resolve_source(root, _string(src.args[0])), folder / dst.right.value
            else:
                yield _resolve_source(root, roots[src.left.id] + _string(src.right)), folder / dst.right.value


def python_shipments(root: Path) -> dict[str, dict[str, str]]:
    """Map Python sources to desktop, portable, setup bundle, offline companion and Rescue."""
    guard = _definitions(root / _resolve_source(root, "guard.py"))
    lib = Path("/") / _string(guard["LIB"])
    files = _names(guard["SOURCES"].generators[0].iter)
    for group in ("SHELL_MODULES", "IMMUNE_MODULES"):
        files.extend(name + ".py" for name in _names(guard[group]))
    result = {_resolve_source(root, name): {"desktop": str(lib / name), "portable": name} for name in files
              if name.endswith(".py") or name == "hearthav"}

    sources = _definitions(root / _resolve_source(root, "portable.py"))["sources"]
    returned, = (node.value for node in sources.body if isinstance(node, ast.Return))
    for name in _names(returned.right):
        if name.endswith(".py"):
            result.setdefault(_resolve_source(root, name), {})["portable"] = name

    for name, editions in list(result.items()):
        if "portable" in editions:
            editions["setup"] = editions["portable"]
    setup = _definitions(root / _resolve_source(root, "build-setup.py"))
    setup_fn = setup["desktop_sources"]
    setup_extra = next(
        node.value.right for node in setup_fn.body
        if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "files" and isinstance(node.value, ast.BinOp)
    )
    for name in _names(setup_extra) + _names(setup["OFFLINE_BUILD_FILES"]):
        if name.endswith(".py"):
            result.setdefault(_resolve_source(root, name), {})["setup"] = name

    runtime = _names(_definitions(root / _resolve_source(root, "recovery.py"))["RUNTIME"])
    offline = _definitions(root / _resolve_source(root, "build-offline.py"))["build"]
    dirs = {}
    for node in ast.walk(offline):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.BinOp):
            key = ast.unparse(node.targets[0])
            if key == "lib":
                dirs[key] = Path("/") / _string(node.value.right)
            elif key == "scanner":
                dirs[key] = dirs["lib"] / _string(node.value.right)
    rescue = _definitions(root / _resolve_source(root, "build-rescue.py"))["stage"]
    script = (root / "boot_rescue/rescue/assemble.sh").read_text(encoding="utf-8")
    app, = re.findall(r"^app=payload(/\S+)$", script, re.M)
    for edition, builder, targets in (("offline", offline, dirs), ("rescue", rescue, {"app": Path(app)})):
        for name, path in _payload(root, builder, targets, runtime):
            result.setdefault(name, {})[edition] = str(path)
    return result


def audit_shipments(sources, shipments):
    """Check local imports against the files actually included in each edition."""
    destinations = {}
    for path, editions in shipments.items():
        for edition, dest in editions.items():
            previous = destinations.setdefault((edition, dest), path)
            if previous != path:
                raise ValueError(f"{edition}: {previous} and {path} both install as {dest}")
        for ref in sources[path]["references"]:
            if ref["kind"] == "type":
                continue
            target = ref["target"]
            missing = editions.keys() - shipments.get(target, {}).keys()
            # check_manual_memory is desktop-only. The staged scanner import test
            # also exercises offline probe loading without this module or guard.
            if (Path(path).name, Path(target).name, ref["kind"]) == ("scanner.py", "scan_preflight.py", "deferred"):
                missing -= {"offline", "rescue"}
            if missing:
                raise ValueError(f"{path}:{ref['line']}: {target} missing from {sorted(missing)}")
