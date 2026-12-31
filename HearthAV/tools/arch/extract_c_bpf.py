# SPDX-License-Identifier: GPL-2.0-only
"""C11, eBPF, ABI ``_Static_assert``, Rust IPC, and Bash script extractor.

Preserves exact ``_c_contracts()`` and ``extract_abi_bpf_ipc()`` behavior for
``test_doc_abi.py`` parity while adding C/H (including legacy BPF) and shell
script LOC metrics for HearthScale v1 polyglot fitness governance.
"""
from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any

from .cache_store import CacheStore, read_and_hash, source_directories
from .extract_rust import extract_ipc_sites_text

_C_STRING = r'"(?:\\.|[^"\\])*"'
_C_LITERAL = _C_STRING + r"|'(?:\\.|[^'\\])*'"
_C_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.M)
_C_TOKEN = re.compile(_C_LITERAL + r"|\w+|\S", re.S)
_MAP_ARITY = {"CONFIG": 4, "MAP": 6, "RING": 2, "SLOTS": 2, "STATE": 2, "TRACK": 4}
_SEC_RE = re.compile(r"\bSEC\s*\(")
_SH_SHEBANG_RE = re.compile(rb"^#!.*(?:/|\s)(?:ba|da|a)?sh(?:\s|$)")


def _strip_c_comments_linear(source: str) -> tuple[str, str | None]:
    """Strip C line/block comments in O(n) while keeping literals and newlines."""
    n = len(source)
    out: list[str] = []
    i = 0
    parse_error: str | None = None
    while i < n:
        ch = source[i]
        if ch in ('"', "'"):
            j = i + 1
            while j < n:
                if source[j] == "\\":
                    j += 2
                    continue
                if source[j] == ch:
                    j += 1
                    break
                j += 1
            out.append(source[i:j])
            i = j
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            end = source.find("\n", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            end = source.find("*/", i + 2)
            if end == -1:
                parse_error = "unclosed_block_comment"
                seg = source[i:]
                out.append(" " + "\n" * seg.count("\n"))
                break
            seg = source[i:end + 2]
            out.append(" " + "\n" * seg.count("\n"))
            i = end + 2
            continue
        out.append(ch)
        i += 1
    return "".join(out), parse_error


def _is_shell_script(path: Path, filename: str) -> bool:
    """Detect ``.sh`` files and extensionless POSIX/Bash scripts by shebang."""
    if filename.endswith(".sh"):
        return True
    if path.suffix or path.is_symlink() or not path.is_file():
        return False
    try:
        with path.open("rb") as fh:
            first = fh.readline(128)
    except OSError:
        return False
    return bool(_SH_SHEBANG_RE.match(first))


def _c_arguments(source: str, tokens: list[re.Match[str]], start: int, where: str) -> tuple[list[str], int]:
    """Split a declaration at outer commas only. Return arguments and the next token index."""
    if start + 1 >= len(tokens) or tokens[start + 1][0] != "(":
        raise ValueError(f"{where} expected argument list")
    offset = tokens[start + 1].end()
    depth = 0
    args: list[str] = []
    for i in range(start + 2, len(tokens)):
        token = tokens[i]
        if depth == 0 and token[0] in (",", ")"):
            arg = source[offset:token.start()].strip()
            if not arg:
                raise ValueError(f"{where} empty argument")
            args.append(re.sub(r"\s*\n\s*", " ", arg))
            if token[0] == ")":
                return args, i + 1
            offset = token.end()
        elif token[0] == "(":
            depth += 1
        elif token[0] == ")":
            depth -= 1
        elif token[0] == ";":
            break
    raise ValueError(f"{where} unterminated argument list")


def _c_contracts(source: str, rel: str):
    """Yield every supported C assertion, eBPF map and hook, or flag its location."""
    def blank(match: re.Match[str]) -> str:
        return " " + "\n" * match[0].count("\n")

    source, _parse_error = _strip_c_comments_linear(source)
    hook = re.search(
        r'^[ \t]*#define\s+HOOK\([^)]*\)\s+SEC\("([^"]+)"\s*#name\)\s+int\s+(\w+)##name\(',
        source.replace("\\\n", " "),
        re.M,
    )
    source = _C_DIRECTIVE.sub(blank, source)
    tokens = list(_C_TOKEN.finditer(source))
    bpf = "/core/bpf/" in rel or rel.endswith(".bpf.c")
    depth = 0
    i = 0
    while i < len(tokens):
        start = i
        word = tokens[i][0]
        i += 1
        if word == "{":
            depth += 1
        elif word == "}":
            depth -= 1
        if word not in ("_Static_assert", "SEC") and not (
            bpf and depth == 0 and word != "BPF_PROG" and word.isupper()
            and i < len(tokens) and tokens[i][0] == "("
        ):
            continue
        line = source.count("\n", 0, tokens[start].start()) + 1
        location = {"file": rel, "line": line}
        where = f"{rel}:{line}: {word}"
        args, i = _c_arguments(source, tokens, start, where)
        after = tokens[i][0] if i < len(tokens) else ""
        if word == "_Static_assert":
            if len(args) != 2 or after != ";" or not re.fullmatch(_C_STRING, args[1]):
                raise ValueError(f"{where} unsupported assertion")
            yield "static_asserts", dict(
                location,
                assertion=args[0].replace("|", "\\|"),
                label=args[1][1:-1].replace("|", "\\|"),
            )
        elif word == "SEC":
            if len(args) != 1 or not re.fullmatch(_C_STRING, args[0]):
                raise ValueError(f"{where} expected a literal section")
            section = args[0][1:-1]
            if section == "license":
                continue
            if section == ".maps":
                if start == 0 or not tokens[start - 1][0].isidentifier():
                    raise ValueError(f"{where} missing map name")
                yield "bpf_maps", dict(location, name=tokens[start - 1][0])
                continue
            fn = re.match(
                r"(?:static\s+)?(?:__always_inline\s+)?int\s+(?:BPF_PROG\s*\(\s*)?(\w+)\s*[(,)]",
                source[tokens[i].start():] if after else "",
            )
            if not fn or fn[1] == "BPF_PROG":
                raise ValueError(f"{where} unknown hook declaration")
            yield "bpf_hooks", dict(location, section=section, family=section.split("/")[0], function=fn[1])
        elif word == "HOOK":
            if not hook or len(args) != 3 or not args[0].isidentifier():
                raise ValueError(f"{where} unknown hook wrapper")
            section = hook[1] + args[0]
            yield "bpf_hooks", dict(location, section=section, family=section.split("/")[0], function=hook[2] + args[0])
        elif word == "LPM":
            if len(args) != 2 or i + 1 >= len(tokens) or tokens[i + 1][0] != "SEC":
                raise ValueError(f"{where} expected an explicit map instance")
        else:
            if len(args) != _MAP_ARITY.get(word) or not args[0].isidentifier() or after not in (";", "="):
                raise ValueError(f"{where} unsupported BPF declaration")
            name = f"{args[0]} ({word}: {', '.join(args[1:])})"
            yield "bpf_maps", dict(location, name=name.replace("|", "\\|"))


def ipc_sites(
    path: Path, calls: str, repo_root: Path, cache: CacheStore | None = None,
    active_keys: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Resolve Rust socket call sites with optional SHA-256 caching."""
    rel = os.path.relpath(path, repo_root).replace(os.sep, "/")
    key = f"ipc:{calls}:{rel}"
    if active_keys is not None:
        active_keys.add(key)
    if cache:
        cached, size, digest = cache.lookup_file(key, path)
        if cached is not None:
            return cached
        raw, size, digest = cache.read_and_hash(path)
    else:
        raw, size, digest = read_and_hash(path)
    sites = extract_ipc_sites_text(raw.decode("utf-8"), rel, calls)
    if cache:
        cache.put(key, size, digest, sites)
    return sites


def _extract_ipc_info(hearth_root: Path, repo_root: Path, cache: CacheStore | None) -> dict[str, Any]:
    ipc_info: dict[str, Any] = {"constants": []}
    ipc_rs = hearth_root / "core" / "crates" / "hearth-ipc" / "src" / "lib.rs"
    if ipc_rs.is_file():
        const_key = "ipc_consts:hearth-ipc"
        if cache:
            consts, size, digest = cache.lookup_file(const_key, ipc_rs)
        else:
            consts, size, digest = None, 0, ""
        if consts is None:
            raw, size, digest = cache.read_and_hash(ipc_rs) if cache else read_and_hash(ipc_rs)
            txt = raw.decode("utf-8", errors="replace")
            consts = [
                {"name": m.group(1), "type": m.group(2).strip(), "value": m.group(3).strip()}
                for m in re.finditer(r'^pub const ([A-Z0-9_]+):\s*([^=]+)=\s*([^;]+);', txt, re.M)
            ]
            if cache:
                cache.put(const_key, size, digest, consts)
        ipc_info["constants"] = consts

    daemon = hearth_root / "core" / "bins" / "hearthd" / "src"
    active_keys: set[str] = set()
    listeners = list(ipc_sites(ipc_rs, "Self::bind", repo_root, cache, active_keys))
    for filename in ("service.rs", "gate.rs"):
        listeners.extend(ipc_sites(daemon / filename, "Listener::bind|Listener::feed", repo_root, cache, active_keys))
    clients: list[dict[str, Any]] = []
    for subtree in ("bins", "crates"):
        for source in sorted((hearth_root / "core" / subtree).glob("*/src/**/*.rs")):
            clients.extend(ipc_sites(source, "ipc::connect", repo_root, cache, active_keys))
    if cache:
        cache.prune_prefix("ipc:", active_keys)
    ipc_info["listener_sites"] = listeners
    ipc_info["client_sites"] = clients
    ipc_info["ctl_sites"] = [s for s in clients if "/bins/hearth-ctl/" in s["file"]]
    ipc_info["listeners"] = sorted({s["name"] for s in listeners})
    ipc_info["ctl_sockets"] = sorted({s["name"] for s in ipc_info["ctl_sites"]})
    return ipc_info


def extract_abi_bpf_ipc(
    hearth_root: Path,
    repo_root: Path,
    cache: CacheStore | None = None,
) -> dict[str, Any]:
    """Extract eBPF hooks/maps, C ABI ``_Static_assert`` contracts, and Rust IPC sites."""
    contracts: dict[str, list[dict[str, Any]]] = {"bpf_hooks": [], "bpf_maps": [], "static_asserts": []}
    c_files: list[Path] = []
    for root, files in source_directories(hearth_root, cache):
        for f in files:
            if f.endswith(".bpf.c") or (f.endswith((".c", ".h")) and not f.startswith("test_")):
                c_files.append(root / f)
    active_keys: set[str] = set()
    for cf in sorted(c_files):
        rel = os.path.relpath(cf, repo_root).replace(os.sep, "/")
        key = f"c_abi:{rel}"
        active_keys.add(key)
        if cache:
            rows, size, digest = cache.lookup_file(key, cf)
            if rows is None:
                raw, size, digest = cache.read_and_hash(cf)
                rows = list(_c_contracts(raw.decode("utf-8"), rel))
                cache.put(key, size, digest, rows)
        else:
            raw, size, digest = read_and_hash(cf)
            rows = list(_c_contracts(raw.decode("utf-8"), rel))
        for kind, row in rows:
            contracts[kind].append(row)
    if cache:
        cache.prune_prefix("c_abi:", active_keys)

    return {**contracts, "ipc": _extract_ipc_info(hearth_root, repo_root, cache)}


def analyze_c_source(src: str, rel: str = "<snippet>") -> dict[str, Any]:
    """Linear-time C/H metrics (LOC, BPF flag, SEC count) safe on 256 KiB stress inputs."""
    loc = src.count("\n")
    if src and not src.endswith("\n"):
        loc += 1
    fname = Path(rel).name
    is_bpf = ".bpf.c" in fname or "/bpf/" in rel or rel.startswith("bpf/")
    stripped, parse_error = _strip_c_comments_linear(src)
    sec_hooks = len(_SEC_RE.findall(stripped))
    return {
        "file": rel,
        "loc": loc,
        "is_bpf": is_bpf,
        "sec_hooks": sec_hooks,
        "is_test": fname.startswith("test_") and not is_bpf,
        "parse_error": parse_error,
    }


def extract_c_and_bash_metrics(
    hearth_root: Path,
    repo_root: Path,
    cache: CacheStore | None = None,
) -> dict[str, Any]:
    """Measure all C/H files (including legacy BPF) and Bash scripts (incl. install-hearthav.sh)."""
    c_rows: list[dict[str, Any]] = []
    sh_rows: list[dict[str, Any]] = []
    c_active: set[str] = set()
    sh_active: set[str] = set()

    for directory, files in source_directories(hearth_root, cache):
        for f in sorted(files):
            p = directory / f
            if f.endswith((".c", ".h")):
                rel = p.relative_to(hearth_root).as_posix()
                key = f"c_met:{rel}"
                c_active.add(key)
                if cache:
                    row, size, digest = cache.lookup_file(key, p)
                    if row is None:
                        raw, size, digest = cache.read_and_hash(p)
                        row = analyze_c_source(raw.decode("utf-8", errors="replace"), rel)
                        row["sha256"] = digest
                        cache.put(key, size, digest, row)
                    elif "sha256" not in row:
                        row = {**row, "sha256": digest}
                else:
                    raw, size, digest = read_and_hash(p)
                    row = analyze_c_source(raw.decode("utf-8", errors="replace"), rel)
                    row["sha256"] = digest
                c_rows.append(row)
            elif _is_shell_script(p, f):
                rel = p.relative_to(hearth_root).as_posix()
                key = f"sh_met:{rel}"
                sh_active.add(key)
                if cache:
                    loc, size, digest = cache.lookup_file(key, p)
                    if loc is None:
                        raw, size, digest = cache.read_and_hash(p)
                        loc = raw.count(b"\n") + (0 if not raw or raw.endswith(b"\n") else 1)
                        cache.put(key, size, digest, loc)
                else:
                    raw, size, digest = read_and_hash(p)
                    loc = raw.count(b"\n") + (0 if not raw or raw.endswith(b"\n") else 1)
                sh_rows.append({"file": rel, "loc": int(loc)})

    install_sh = repo_root / "install-hearthav.sh"
    if install_sh.is_file():
        key = "sh_met:../install-hearthav.sh"
        sh_active.add(key)
        if cache:
            loc, size, digest = cache.lookup_file(key, install_sh)
            if loc is None:
                raw, size, digest = cache.read_and_hash(install_sh)
                loc = raw.count(b"\n") + (0 if not raw or raw.endswith(b"\n") else 1)
                cache.put(key, size, digest, loc)
        else:
            raw, size, digest = read_and_hash(install_sh)
            loc = raw.count(b"\n") + (0 if not raw or raw.endswith(b"\n") else 1)
        sh_rows.append({"file": "install-hearthav.sh", "loc": int(loc)})

    if cache:
        cache.prune_prefix("c_met:", c_active)
        cache.prune_prefix("sh_met:", sh_active)

    c_rows.sort(key=lambda r: (-r["loc"], r["file"]))
    sh_rows.sort(key=lambda r: (-r["loc"], r["file"]))
    return {
        "c_files": c_rows,
        "c_total_loc": sum(r["loc"] for r in c_rows),
        "bpf_files": sum(1 for r in c_rows if r["is_bpf"]),
        "bpf_total_loc": sum(r["loc"] for r in c_rows if r["is_bpf"]),
        "sh_files": sh_rows,
        "sh_total_loc": sum(r["loc"] for r in sh_rows),
    }
