# SPDX-License-Identifier: GPL-2.0-only
"""Comment- and string-aware Rust workspace extractor.

Preserves all ``gen_docs.py`` Rust workspace fields while adding linear-time,
comment/string-safe scanning for:
  - Rust function spans (``long_functions`` >= 300 LOC),
  - non-comment/non-string ``unsafe`` token counts,
  - non-test ``.unwrap(`` call counts (skipping ``#[cfg(test)]`` blocks and test files),
  - ``forbid(unsafe_code)`` presence,
  - cached ``ipc::connect`` / listener socket call sites.
"""
from __future__ import annotations

from bisect import bisect_left
from pathlib import Path
import os
import re
from typing import Any

from .cache_store import CacheStore, read_and_hash, source_directories

_PUB_RE = re.compile(r"^\s*pub(?:\([^)]+\))?\s+(?:async\s+)?(?:fn|struct|enum|trait|type|const)\b")
_UNSAFE_RE = re.compile(r"\bunsafe\b")
_UNWRAP_RE = re.compile(
    r"(?:\.unwrap\s*\(|\b(?:Option|Result)::unwrap\s*\(|\.expect\s*\("
    r"|\.unwrap_or_else\s*\([^;{]*\b(?:panic|unreachable)!\s*\()"
)
_FORBID_UNSAFE_RE = re.compile(r"#!?\[\s*forbid\s*\(\s*unsafe_code\s*\)\s*\]")
_FN_DECL_RE = re.compile(
    r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:default\s+)?(?:const\s+)?(?:async\s+)?"
    r"(?:unsafe\s+)?(?:extern\s+(?:\"[^\"]+\"\s+)?)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_CFG_TEST_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*(?:test|all\s*\((?![^)]*\bnot\s*\(\s*test\b)[^)]*\btest\b[^)]*\))\s*\)\s*\]"
)
_MOD_TESTS_GATED_RE = re.compile(
    r"#\[\s*cfg\s*\(\s*(?:test|all\s*\((?![^)]*\bnot\s*\(\s*test\b)[^)]*\btest\b[^)]*\))\s*\)\s*\]"
    r"(?:\s*#\[[^\]]*\])*\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+tests\s*;"
)
_CONST_STR_RE = re.compile(r'^\s*const (\w+): &str = "([^"]+)";', re.M)
_LET_JOIN_RE = re.compile(r'^\s*let (\w+) = (\w+\.join\([^\n;]+\));', re.M)
_CRATE_TESTS_RE = re.compile(r"(?:^|/)core/(?:crates|bins)/[^/]+/tests/")


def _match_raw_string(src: str, pos: int, n: int) -> int:
    """If ``src[pos:]`` starts a raw string ``r#*\"...\"#*``, return end index else ``-1``."""
    j = pos
    if j < n and src[j] == "b":
        j += 1
    if j >= n or src[j] != "r":
        return -1
    j += 1
    hashes = 0
    while j < n and src[j] == "#":
        hashes += 1
        j += 1
    if j >= n or src[j] != '"':
        return -1
    closer = '"' + ("#" * hashes)
    end = src.find(closer, j + 1)
    return n if end == -1 else end + len(closer)


def _skip_quoted(src: str, pos: int, n: int) -> int:
    """Skip a double-quoted Rust string starting at ``pos`` (``\"``)."""
    j = pos + 1
    while j < n:
        ch = src[j]
        if ch == "\\":
            j += 2
            continue
        if ch == '"':
            return j + 1
        j += 1
    return n


def _skip_char_literal(src: str, pos: int, n: int) -> int:
    """Skip a Rust char literal if present at ``pos``; return ``-1`` for lifetimes."""
    if pos + 1 >= n:
        return -1
    nxt = src[pos + 1]
    if nxt == "\\":
        end = src.find("'", pos + 2)
        if end != -1 and end - pos <= 10:
            return end + 1
        return -1
    if pos + 2 < n and src[pos + 2] == "'":
        return pos + 3
    return -1


def _strip_rust_with_status(src: str) -> tuple[str, str | None]:
    """Blank comments and string/char literals in O(n); never erase tail on unclosed ``/*``."""
    n = len(src)
    out: list[str] = []
    i = 0
    parse_error: str | None = None
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            end = src.find("\n", i + 2)
            if end == -1:
                out.append(" " * (n - i))
                break
            out.append(" " * (end - i))
            i = end
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            j = i + 2
            newlines = 0
            while j < n and depth > 0:
                if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                    depth += 1
                    j += 2
                elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                    depth -= 1
                    j += 2
                else:
                    if src[j] == "\n":
                        newlines += 1
                    j += 1
            if depth > 0:
                # Fail-closed: preserve unclosed tail tokens so prod unsafe/unwrap stay visible.
                parse_error = "unclosed_block_comment"
                out.append("  ")
                out.append(src[i + 2:j])
            else:
                span = j - i
                out.append("\n" * newlines + " " * (span - newlines))
            i = j
            continue
        if ch in ("r", "b"):
            raw_end = _match_raw_string(src, i, n)
            if raw_end != -1:
                seg = src[i:raw_end]
                nl = seg.count("\n")
                out.append("\n" * nl + " " * (len(seg) - nl))
                i = raw_end
                continue
            if ch == "b" and i + 1 < n and src[i + 1] == '"':
                end = _skip_quoted(src, i + 1, n)
                seg = src[i:end]
                nl = seg.count("\n")
                out.append('"' + "\n" * nl + " " * max(0, len(seg) - nl - 2) + '"')
                i = end
                continue
            if ch == "b" and i + 1 < n and src[i + 1] == "'":
                end = _skip_char_literal(src, i + 1, n)
                if end != -1:
                    out.append(" " * (end - i))
                    i = end
                    continue
        if ch == '"':
            end = _skip_quoted(src, i, n)
            seg = src[i:end]
            nl = seg.count("\n")
            out.append('"' + "\n" * nl + " " * max(0, len(seg) - nl - 2) + '"')
            i = end
            continue
        if ch == "'":
            end = _skip_char_literal(src, i, n)
            if end != -1:
                out.append(" " * (end - i))
                i = end
                continue
        out.append(ch)
        i += 1
    return "".join(out), parse_error


def strip_rust_comments_and_strings(src: str) -> str:
    """Blank comments and string/char literals in O(n) while preserving newlines & indices."""
    code, _err = _strip_rust_with_status(src)
    return code


def _build_brace_map(code: str) -> dict[int, int]:
    """Map every ``{`` index to its matching ``}`` index in a single O(n) pass."""
    stack: list[int] = []
    pairs: dict[int, int] = {}
    for idx, ch in enumerate(code):
        if ch == "{":
            stack.append(idx)
        elif ch == "}" and stack:
            pairs[stack.pop()] = idx
    return pairs


def _mask_cfg_test_with_status(
    code: str, brace_map: dict[int, int] | None = None,
) -> tuple[str, str | None]:
    """Blank items annotated with ``#[cfg(test)]`` in strict O(n); never erase past unclosed ``{``."""
    matches = list(_CFG_TEST_RE.finditer(code))
    if not matches:
        return code, None
    bmap = brace_map if brace_map is not None else _build_brace_map(code)
    delims = [i for i, ch in enumerate(code) if ch in ("{", ";")]
    if not delims:
        return code, None
    chars = list(code)
    masked_until = -1
    parse_error: str | None = None
    for m in matches:
        if m.start() < masked_until:
            continue
        pos = bisect_left(delims, m.end())
        if pos >= len(delims):
            break
        d_idx = delims[pos]
        if d_idx < masked_until:
            continue
        if chars[d_idx] != "{":
            continue
        end = bmap.get(d_idx)
        if end is None:
            # Fail-closed: do NOT blank to EOF on unclosed brace after #[cfg(test)].
            parse_error = "unclosed_cfg_test_brace"
            continue
        for k in range(d_idx, end + 1):
            if chars[k] != "\n":
                chars[k] = " "
        masked_until = end + 1
    return "".join(chars), parse_error


def _mask_cfg_test_items(code: str, brace_map: dict[int, int] | None = None) -> str:
    """Blank out items annotated with ``#[cfg(test)]`` while preserving line count."""
    masked, _err = _mask_cfg_test_with_status(code, brace_map=brace_map)
    return masked


def _has_gated_mod_tests_decl(rs_path: Path) -> bool:
    """Return True only when a sibling parent module gates ``mod tests;`` with ``#[cfg(test)]``."""
    parent = rs_path.parent
    candidates = [parent / "mod.rs", parent / "lib.rs", parent / "main.rs", parent.parent / f"{parent.name}.rs"]
    for cand in candidates:
        if not cand.is_file():
            continue
        try:
            txt = cand.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        stripped, _err = _strip_rust_with_status(txt)
        if _MOD_TESTS_GATED_RE.search(stripped):
            return True
    return False


def _is_test_rust_path(rel: str, member_rel: str | None = None, *, is_gated_test: bool = False) -> bool:
    norm = rel.replace("\\", "/")
    if is_gated_test:
        return True
    if member_rel is not None:
        return member_rel.replace("\\", "/").startswith("tests/")
    return norm.startswith("tests/") or bool(_CRATE_TESTS_RE.search(norm))


def _skip_generic_params(code: str, j: int, limit: int, bmap: dict[int, int]) -> int:
    """Advance past balanced ``<...>`` generics within ``[j, limit)``, jumping ``const { ... }`` blocks."""
    angle_depth = 0
    while j < limit:
        ch = code[j]
        if ch == "<":
            angle_depth += 1
        elif ch == ">":
            angle_depth -= 1
            if angle_depth == 0:
                return j + 1
        elif ch == "{" and j in bmap:
            end = bmap[j]
            if end < limit:
                j = end + 1
                continue
            return limit
        elif ch == ";" and angle_depth == 0:
            return j
        j += 1
    return j


def _find_fn_body_brace(code: str, start: int, limit: int, bmap: dict[int, int]) -> int:
    """Find the opening ``{`` of a Rust function body strictly within ``[start, limit)``."""
    j = start
    while j < limit and code[j] in " \t\r\n":
        j += 1
    if j < limit and code[j] == "<":
        j = _skip_generic_params(code, j, limit, bmap)
    paren_depth = 0
    while j < limit:
        ch = code[j]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth = max(0, paren_depth - 1)
        elif paren_depth == 0 and ch == "<":
            j = _skip_generic_params(code, j, limit, bmap)
            continue
        elif paren_depth == 0 and ch == ";":
            return -1
        elif paren_depth == 0 and ch == "{":
            return j
        j += 1
    return -1


def _scan_rust_long_functions(
    code: str, rel: str, threshold: int = 300, brace_map: dict[int, int] | None = None,
) -> list[dict[str, Any]]:
    """Scan non-comment/non-string Rust source for functions with span >= threshold LOC in O(n)."""
    out: list[dict[str, Any]] = []
    n = len(code)
    line_starts = [0]
    pos = code.find("\n")
    while pos != -1:
        line_starts.append(pos + 1)
        pos = code.find("\n", pos + 1)
    # Even a body spanning the entire file must reach the inclusive minimum.
    if len(line_starts) < threshold:
        return out

    def line_of(offset: int) -> int:
        return bisect_left(line_starts, offset + 1)

    bmap = brace_map if brace_map is not None else _build_brace_map(code)
    fn_matches = list(_FN_DECL_RE.finditer(code))
    for k, m in enumerate(fn_matches):
        limit = fn_matches[k + 1].start() if k + 1 < len(fn_matches) else n
        open_brace = _find_fn_body_brace(code, m.end(), limit, bmap)
        if open_brace == -1:
            continue
        end_brace = bmap.get(open_brace, n - 1)
        start_line = line_of(m.start())
        end_line = line_of(end_brace)
        span = end_line - start_line + 1
        if span >= threshold:
            out.append({"file": rel, "name": m.group(1), "line": start_line, "end_line": end_line, "loc": span})
    out.sort(key=lambda item: (-item["loc"], item["line"], item["name"]))
    return out


def analyze_rust_source(
    src: str, rel: str = "<snippet>", member_rel: str | None = None, *, is_gated_test: bool = False,
) -> dict[str, Any]:
    """Extract docstring, function-LOC, unsafe, and non-test unwrap/expect metrics for one Rust file."""
    lines = src.splitlines()
    file_loc = len(lines)
    has_mod_doc = any(ln.strip().startswith("//!") for ln in lines[:30])
    pub_total = pub_doc = 0
    for i, ln in enumerate(lines):
        if _PUB_RE.match(ln):
            pub_total += 1
            prev = "\n".join(lines[max(0, i - 4):i])
            if "///" in prev or "#[doc" in prev:
                pub_doc += 1

    code, parse_error = _strip_rust_with_status(src)
    bmap = _build_brace_map(code)
    unsafe_tokens = len(_UNSAFE_RE.findall(code))
    forbid_unsafe = bool(_FORBID_UNSAFE_RE.search(code))
    if _is_test_rust_path(rel, member_rel=member_rel, is_gated_test=is_gated_test):
        unwrap_tokens = 0
    else:
        non_test_code, mask_error = _mask_cfg_test_with_status(code, brace_map=bmap)
        if parse_error is None:
            parse_error = mask_error
        unwrap_tokens = len(_UNWRAP_RE.findall(non_test_code))
    long_fns = _scan_rust_long_functions(code, rel, threshold=300, brace_map=bmap)
    return {
        "loc": file_loc,
        "has_mod_doc": has_mod_doc,
        "pub_total": pub_total,
        "pub_doc": pub_doc,
        "unsafe_tokens": unsafe_tokens,
        "unwrap_tokens": unwrap_tokens,
        "forbid_unsafe": forbid_unsafe,
        "long_functions": long_fns,
        "parse_error": parse_error,
    }


def extract_ipc_sites_text(src: str, rel: str, calls: str) -> list[dict[str, Any]]:
    """Resolve literal, per-user, and named paths used in Rust socket calls."""
    constants = dict(_CONST_STR_RE.findall(src))
    paths = dict(_LET_JOIN_RE.findall(src))
    sites: list[dict[str, Any]] = []
    for call in re.finditer(rf'\b(?:{calls})\(\s*&([^,\n]+)', src):
        line = src.count("\n", 0, call.start()) + 1
        arg = call[1].strip()
        expr = paths.get(arg, arg)
        match = re.fullmatch(r'.+\.join\((?:format!\()?(?:"([^"]+)"|(\w+))\)\)?', expr)
        name = (match[1] or constants.get(match[2])) if match else None
        if not name:
            raise ValueError(f"{rel}:{line}: unresolved IPC path {arg}")
        sites.append({"file": rel, "line": line, "name": name.split("/")[-1]})
    return sites


def _entry_summary(entry: Path) -> str:
    if not entry.is_file():
        return "(no module //! doc)"
    for line in entry.read_text(encoding="utf-8", errors="replace").splitlines()[:25]:
        s = line.strip()
        if s.startswith("//!"):
            cand = s[3:].strip()
            if cand:
                return cand.replace("|", "\\|")
    return "(no module //! doc)"


def _has_gated_mod_tests_decl_cached(
    rs_path: Path,
    repo_root: Path,
    cache: CacheStore | None,
    dir_memo: dict[Path, bool],
    active_gt_keys: set[str],
) -> bool:
    """Cached wrapper around parent ``#[cfg(test)] mod tests;`` lookup keyed on SHA-256."""
    parent = rs_path.parent
    if parent in dir_memo:
        return dir_memo[parent]
    candidates = (parent / "mod.rs", parent / "lib.rs", parent / "main.rs", parent.parent / f"{parent.name}.rs")
    result = False
    for cand in candidates:
        if not cand.is_file():
            continue
        if cache and cache.enabled:
            rel = os.path.relpath(cand, repo_root).replace(os.sep, "/")
            key = f"rs_gt:{rel}"
            active_gt_keys.add(key)
            try:
                cached, size, digest = cache.lookup_file(key, cand)
                if cached is None:
                    raw, size, digest = cache.read_and_hash(cand)
                    stripped, _err = _strip_rust_with_status(raw.decode("utf-8", errors="replace"))
                    cached = bool(_MOD_TESTS_GATED_RE.search(stripped))
                    cache.put(key, size, digest, cached)
            except OSError:
                continue
            if cached:
                result = True
                break
        else:
            try:
                txt = cand.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            stripped, _err = _strip_rust_with_status(txt)
            if _MOD_TESTS_GATED_RE.search(stripped):
                result = True
                break
    dir_memo[parent] = result
    return result


def _collect_member_rs_files(hearth_root: Path, cache: CacheStore | None) -> dict[Path, list[Path]]:
    """Group ``.rs`` files by ``core/{crates,bins}/<member>`` from the shared source walk."""
    by_member: dict[Path, list[Path]] = {}
    root_str = str(hearth_root)
    for folder, files in source_directories(hearth_root, cache):
        fstr = str(folder)
        if fstr == root_str:
            continue
        rel = fstr[len(root_str) + 1 :].replace(os.sep, "/")
        parts = rel.split("/", 3)
        if len(parts) >= 3 and parts[0] == "core" and parts[1] in ("crates", "bins"):
            mdir = hearth_root / "core" / parts[1] / parts[2]
            bucket = by_member.setdefault(mdir, [])
            for fname in files:
                if fname.endswith(".rs"):
                    bucket.append(folder / fname)
    return by_member


def extract_rust_workspace(
    hearth_root: Path,
    repo_root: Path,
    cache: CacheStore | None = None,
) -> tuple[dict[str, dict[str, Any]], dict[str, int]]:
    """Extract all Rust workspace crates and binaries with incremental caching."""
    items: dict[str, dict[str, Any]] = {}
    doc_stats = {"rs_files": 0, "rs_mod_doc": 0, "pub_total": 0, "pub_doc": 0, "rs_loc": 0}
    active_keys: set[str] = set()
    active_gt_keys: set[str] = set()
    active_toml_keys: set[str] = set()
    active_sum_keys: set[str] = set()
    gt_dir_memo: dict[Path, bool] = {}
    rs_by_member = _collect_member_rs_files(hearth_root, cache)

    for kind, folder in (("crate", "crates"), ("bin", "bins")):
        base = hearth_root / "core" / folder
        if not base.is_dir():
            continue
        for member in sorted(p for p in base.iterdir() if p.is_dir() and (p / "Cargo.toml").is_file()):
            toml_path = member / "Cargo.toml"
            if cache and cache.enabled:
                toml_key = f"rs_toml:{os.path.relpath(toml_path, repo_root).replace(os.sep, '/')}"
                active_toml_keys.add(toml_key)
                toml_meta, tsize, tdigest = cache.lookup_file(toml_key, toml_path)
                if toml_meta is None:
                    traw, tsize, tdigest = cache.read_and_hash(toml_path)
                    toml_txt = traw.decode("utf-8", errors="replace")
                    m_name = re.search(r'^name\s*=\s*"([^"]+)"', toml_txt, re.M)
                    toml_meta = {
                        "name": m_name.group(1) if m_name else member.name,
                        "deps": sorted(set(re.findall(r"^(hearth-[a-z0-9-]+)\s*=", toml_txt, re.M))),
                    }
                    cache.put(toml_key, tsize, tdigest, toml_meta)
                name, deps = toml_meta["name"], list(toml_meta["deps"])
            else:
                toml_txt = toml_path.read_text(encoding="utf-8", errors="replace")
                m_name = re.search(r'^name\s*=\s*"([^"]+)"', toml_txt, re.M)
                name = m_name.group(1) if m_name else member.name
                deps = sorted(set(re.findall(r"^(hearth-[a-z0-9-]+)\s*=", toml_txt, re.M)))
            entry = member / "src" / ("lib.rs" if kind == "crate" else "main.rs")
            if cache and cache.enabled and entry.is_file():
                sum_key = f"rs_sum:{os.path.relpath(entry, repo_root).replace(os.sep, '/')}"
                active_sum_keys.add(sum_key)
                summary, esize, edigest = cache.lookup_file(sum_key, entry)
                if summary is None:
                    summary = _entry_summary(entry)
                    cache.put(sum_key, esize, edigest, summary)
            else:
                summary = _entry_summary(entry)

            loc = unsafe_total = unwrap_total = 0
            forbid_any = False
            member_files: list[dict[str, Any]] = []
            member_long_fns: list[dict[str, Any]] = []
            for rs in sorted(rs_by_member.get(member, ())):
                member_rel = rs.relative_to(member).as_posix()
                rel = os.path.relpath(rs, repo_root).replace(os.sep, "/")
                gated_test = (
                    rs.name == "tests.rs"
                    and _has_gated_mod_tests_decl_cached(rs, repo_root, cache, gt_dir_memo, active_gt_keys)
                )
                ctx_tag = "gt=1" if gated_test else "gt=0"
                cache_key = f"rs:{rel}"
                active_keys.add(cache_key)
                if cache:
                    metrics, size, digest = cache.lookup_file(cache_key, rs, ctx_tag)
                    if metrics is None:
                        raw, size, digest = cache.read_and_hash(rs)
                        metrics = analyze_rust_source(
                            raw.decode("utf-8", errors="replace"), rel,
                            member_rel=member_rel, is_gated_test=gated_test,
                        )
                        cache.put(cache_key, size, digest, metrics, ctx_tag)
                else:
                    raw, size, digest = read_and_hash(rs)
                    metrics = analyze_rust_source(
                        raw.decode("utf-8", errors="replace"), rel,
                        member_rel=member_rel, is_gated_test=gated_test,
                    )

                doc_stats["rs_files"] += 1
                doc_stats["rs_loc"] += metrics["loc"]
                doc_stats["rs_mod_doc"] += int(bool(metrics["has_mod_doc"]))
                doc_stats["pub_total"] += metrics["pub_total"]
                doc_stats["pub_doc"] += metrics["pub_doc"]
                loc += metrics["loc"]
                unsafe_total += metrics["unsafe_tokens"]
                unwrap_total += metrics["unwrap_tokens"]
                forbid_any = forbid_any or bool(metrics["forbid_unsafe"])
                member_long_fns.extend(metrics["long_functions"])
                member_files.append({
                    "path": rel,
                    "loc": metrics["loc"],
                    "unsafe_tokens": metrics["unsafe_tokens"],
                    "unwrap_tokens": metrics["unwrap_tokens"],
                    "forbid_unsafe": metrics["forbid_unsafe"],
                })

            items[name] = {
                "name": name,
                "kind": kind,
                "path": os.path.relpath(member, repo_root).replace(os.sep, "/"),
                "loc": loc,
                "files": member_files,
                "summary": summary,
                "deps": deps,
                "depended_by": [],
                "unsafe_tokens": unsafe_total,
                "unwrap_tokens": unwrap_total,
                "forbid_unsafe": forbid_any,
                "long_functions": sorted(member_long_fns, key=lambda x: (-x["loc"], x["file"], x["line"])),
            }

    if cache:
        cache.prune_prefix("rs:", active_keys)
        cache.prune_prefix("rs_gt:", active_gt_keys)
        cache.prune_prefix("rs_toml:", active_toml_keys)
        cache.prune_prefix("rs_sum:", active_sum_keys)

    for name, info in items.items():
        for d in info["deps"]:
            if d in items:
                items[d]["depended_by"].append(name)
    for info in items.values():
        info["depended_by"].sort()

    return items, doc_stats
