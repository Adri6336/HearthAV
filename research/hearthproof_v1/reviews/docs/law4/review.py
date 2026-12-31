#!/usr/bin/env python3
"""Compare frozen documentation tools on isolated synthetic files from a local Git clone."""
import builtins
import errno
import hashlib
import io
import itertools
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
from unittest.mock import patch

HERE = Path(__file__).resolve()
INPUT = HERE.with_name("cases.json").read_bytes()
CASES = json.loads(INPUT)
MANIFEST = {"subsystems": [{"id": "garden", "subdirs": ["orchard"], "py_modules": [],
                            "rust_crates": [], "rust_bins": []}]}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def signature(data):
    return sha(json.dumps(data, sort_keys=True, separators=(",", ":")).encode())


def stage(rev, folder):
    git = ["git", "--no-replace-objects"]
    tools = "HearthAV/tools/"
    paths = subprocess.check_output(git + ["ls-tree", "-r", "--name-only", rev, "--",
                                            tools + "arch"]).decode().splitlines()
    paths = [p for p in paths if p.endswith(".py")]
    paths.extend(tools + p for p in ("python_graph.py", "shipments.py", "gen_docs.py"))
    requests = "".join(f"{rev}:{p}\n" for p in paths).encode()
    stream = io.BytesIO(subprocess.check_output(git + ["cat-file", "--batch"], input=requests))
    files = {}
    for path in paths:
        _, kind, size = stream.readline().split()
        assert kind == b"blob"
        data = stream.read(int(size))
        assert len(data) == int(size) and stream.read(1) == b"\n"
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        files[path] = sha(data)
    assert not stream.read()
    return files


def change(path, old, new):
    st, raw = path.stat(), path.read_bytes()
    assert old in raw and len(old) == len(new)
    path.write_bytes(raw.replace(old, new))
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))
    assert path.stat().st_mtime_ns == st.st_mtime_ns and path.stat().st_size == st.st_size


def fresh(path, enabled=True):
    return CacheStore(path, ANALYZER_VERSION, enabled=enabled)


def graph_checks():
    root = Path.cwd() / "graph"
    (root / "orchard").mkdir(parents=True)
    cachefile = root.parent / "graph.json"
    imports = CASES["imports"]
    readers = [f"orchard/{name}.py" for name in CASES["importers"]]
    editions = CASES["editions"]
    for name in readers:
        (root / name).write_bytes(b"import nectar\n")
    peers = {(ed, mod): f"orchard/{ed}_{mod}.py" for ed in editions for mod in imports}
    for name in peers.values():
        (root / name).write_bytes(b"# tree\n")
    local = "orchard/nectar.py"
    orders = list(itertools.permutations(editions))
    steps = [("order", order) for order in orders] + [(step, orders[-1]) for step in CASES["changes"][1:]]
    rows, moved, changed, seed_hits = [], set(), False, None
    for step, order in steps:
        if step == "move last peer":
            moved.add(order[-1])
        elif step == "move all peers":
            moved.update(order)
        elif step == "restore":
            moved.clear()
        elif step == "rewrite import":
            change(root / readers[0], b"nectar", b"pollen")
            changed = True
        elif step == "local peer":
            (root / local).write_bytes(b"# tree\n")
        elif step == "remove local peer":
            (root / local).unlink()
        groups = [order, order, order[::-1]]
        ship = {name: {e: f"bundle/{Path(name).name}" for e in group} for name, group in zip(readers, groups)}
        for (ed, mod), name in peers.items():
            directory = "elsewhere" if ed in moved and mod == "nectar" else "bundle"
            ship[name] = {ed: f"{directory}/{mod}.py"}
        expected = {}
        for i, (name, group) in enumerate(zip(readers, groups)):
            mod = imports[int(changed and i == 0)]
            winner = next((peers[ed, mod] for ed in reversed(group) if mod != "nectar" or ed not in moved), None)
            if mod == "nectar" and (root / local).is_file():
                winner = local
            expected[name] = [] if not winner else [{"kind": "module", "target": winner, "line": 1}]
        cold = graph.source_index(root, MANIFEST, ship)
        assert {name: cold[name]["references"] for name in readers} == expected, step
        assert cached_graph.cached_source_index(root, MANIFEST, ship, graph) == cold
        cache = fresh(cachefile)
        warm = cached_graph.cached_source_index(root, MANIFEST, ship, graph, cache)
        assert warm == cold and set(cache.entries) == {"py_ref:" + name for name in warm}
        assert cache.hits + cache.misses == len(warm)
        if step == "warm repeat":
            assert not cache.misses
        if step == "rewrite import":
            assert cache.misses == 1
        if step in ("local peer", "remove local peer"):
            assert not cache.hits
        cache.save()
        if not rows:
            seed = root.parent.parent / "baseline.json"
            if sys.argv[1] == "before":
                seed.write_bytes(cachefile.read_bytes())
            else:
                old = fresh(seed)
                assert cached_graph.cached_source_index(root, MANIFEST, ship, graph, old) == cold
                seed_hits = old.hits
                assert old.hits == len(cold) and old.entries == cache.entries and not old.dropped
        rows.append({"step": step, "order": order, "hits": cache.hits, "misses": cache.misses,
                     "targets": [row[0]["target"] if row else None for row in expected.values()],
                     "graph_sha256": signature(warm), "cache_sha256": sha(cachefile.read_bytes())})
    return rows, seed_hits


def link_checks():
    root = Path.cwd() / "links"
    product = root / "HearthAV"
    docs = dict(CASES["links"])
    for rel, targets in docs.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        text = "".join(f"[fruit]({t})\n" for t in targets)
        path.write_bytes((text + "[here](#top) [web](https://example.invalid/) [mail](mailto:nobody@example.invalid)\n").encode())
    rim, bay, common = product / "rim/fig.txt", product / "bay/fig.txt", product / "common.txt"
    rim.touch()
    common.touch()
    edited = "HearthAV/rim/first.md"
    rows = []
    for step, count in CASES["links_broken"].items():
        if step == "move":
            rim.rename(bay)
        elif step == "both":
            rim.touch()
        elif step == "remove_common":
            common.unlink()
        elif step == "edit_doc":
            change(root / edited, b"fig.txt", b"nut.txt")
            docs[edited] = [t.replace("fig.txt", "nut.txt") for t in docs[edited]]
        elif step == "remove_doc":
            (root / edited).unlink()
            del docs[edited]
        all_links = [(rel, t.split("#")[0]) for rel in sorted(docs) for t in docs[rel]]
        missing = [(rel, t) for rel, t in all_links if not ((root / rel).parent / t).is_file()]
        assert len(missing) == count, step
        cache = fresh(root / "cache.json")
        result = fitness_gates.audit_markdown_links(product, root, cache)
        assert result == fitness_gates.audit_markdown_links(product, root) == (len(all_links), missing)
        assert set(cache.entries) == {"md:" + doc for doc in docs}
        assert cache.misses == {"cold": len(docs), "edit_doc": 1}.get(step, 0)
        cache.save()
        rows.append({"step": step, "checked": result[0], "broken": result[1],
                     "hits": cache.hits, "misses": cache.misses})
    return rows


def contracts():
    root = Path.cwd() / "contracts"
    product = root / "HearthAV"
    tool = product / "tools/hearth_contracts.py"
    header = product / "contracts/tree.h"
    for path in (tool, header):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"# one\n")
    traces, rows = [], []
    real_import = builtins.__import__

    def observed_import(name, *args, **kwargs):
        if name == "hearth_contracts":
            imports.append(name)
        return real_import(name, *args, **kwargs)

    def checker(repo, verify_c):
        assert repo == root and verify_c == cc
        calls.append(verify_c)
        if step == "fail":
            raise ValueError("fixture rejected")
        return {"c_verified": verify_c}

    stub = types.SimpleNamespace(ContractError=ValueError, check_all=checker)
    previous = ""
    for i, step in enumerate(CASES["contracts"]["actions"]):
        calls, imports = [], []
        cc = step not in ("no_cc", "warm_no_cc")
        if step == "change_header":
            change(header, b"one", b"two")
        if step == "change_checker":
            change(tool, b"one", b"two")
        if step == "fail" and previous != step:
            change(header, b"two", b"six")
        previous = step
        cache = fresh(root / "cache.json", enabled=step != "disabled")
        with patch.object(gen_docs, "REPO_ROOT", root), patch.object(gen_docs, "HEARTH_ROOT", product), \
                patch.dict(sys.modules, {"hearth_contracts": stub}), patch.object(builtins, "__import__", observed_import), \
                patch.object(shutil, "which", return_value="compiler" if cc else None):
            outcome = gen_docs._check_contracts_cached(cache)
        assert outcome == (["fixture rejected"] if step == "fail" else [])
        assert len(calls) == CASES["contracts"]["checker_ran"][i]
        assert len(imports) == (1 if sys.argv[1] == "before" else len(calls))
        cache.save()
        rows.append({"step": step, "checker_verify_c": calls, "errors": outcome, "hits": cache.hits})
        traces.append(len(imports))
    return rows, traces


def validation():
    root = Path.cwd() / "validation"
    product = root / "HearthAV"
    orchard = product / "orchard"
    orchard.mkdir(parents=True)
    checks = {}

    def expect(name, check, exc=ValueError, match=""):
        try:
            check()
        except exc as error:
            assert match in str(error), error
            if isinstance(error, OSError):
                assert error.errno == errno.ELOOP
            checks[name] = str(error) if exc == ValueError else type(error).__name__
        else:
            raise AssertionError(name)

    readers = {
        "source": ("plant.py", lambda c: cached_graph.cached_source_index(product, MANIFEST, {}, graph, c)),
        "document": ("paper.md", lambda c: fitness_gates.audit_markdown_links(product, root, c)),
        "header": ("rose.h", lambda c: extract_c_bpf.extract_c_and_bash_metrics(product, root, c)),
    }
    for kind, (name, reader) in readers.items():
        path = orchard / name
        path.write_bytes(b"# garden\n")
        cachefile = root / (kind + ".json")
        c = fresh(cachefile)
        first = reader(c)
        assert c.save()
        c = fresh(cachefile)
        assert reader(c) == first and c.hits == 1
        copy = root / name
        path.rename(copy)
        path.symlink_to(copy)
        expect(kind + "_symlink", lambda: reader(fresh(cachefile)), OSError)
        path.unlink()
        copy.rename(path)
    source = orchard / "plant.py"
    source.write_bytes(b"# garde\xff\n")
    source_cache = root / "source.json"
    index = readers["source"][1]
    expect("invalid_utf8", lambda: index(fresh(source_cache)), UnicodeDecodeError)
    shortcut = root / "shortcut.json"
    shortcut.symlink_to(source_cache)
    broken = root / "broken.json"
    broken.write_bytes(b'{"schema_version":')
    for name, cache in (("cache_symlink", fresh(shortcut)), ("broken_cache", fresh(broken)),
                        ("wrong_cache_version", CacheStore(source_cache, "old-version"))):
        assert cache.dropped and not cache.entries
        checks[name] = "dropped"
    source.unlink()
    pruned = fresh(source_cache)
    assert pruned.entries and index(pruned) == {} and not pruned.entries
    assert pruned.save() and not fresh(source_cache).entries
    checks["source_prune"] = "removed"
    expect("missing_entrypoint", lambda: graph.python_paths(product, {"missing"}), match="Missing Python entrypoints")
    (orchard / "cart").write_bytes(b"#!/usr/bin/python3\n")
    for folder in ("__pycache__", "target", "docs"):
        (orchard / folder).mkdir()
        (orchard / folder / "ignored.py").touch()
    expect("unregistered_entrypoint", lambda: graph.python_paths(product, {}), match="Declare Python entrypoint")
    assert graph.python_paths(product, {"orchard/cart"}) == ["orchard/cart"]

    def chain(*names, kind="module"):
        return {name: {"role": "runtime", "owner": "garden", "references":
                       [{"target": names[i + 1], "kind": kind, "line": 1}] if i + 1 < len(names) else []}
                for i, name in enumerate(names)}

    scan, pre, guard = "x/scanner.py", "y/scan_preflight.py", "z/guard.py"
    pair = {scan: {"desktop": "scan", "offline": "scan", "rescue": "scan"}, pre: {"desktop": "pre"}}
    delayed = chain(scan, pre, kind="deferred")
    shipments.audit_shipments(delayed, pair)
    checks["deferred_exception"] = "accepted"
    expect("eager_exception_refused", lambda: shipments.audit_shipments(chain(scan, pre), pair), match="missing from")
    expect("destination_collision", lambda: shipments.audit_shipments(delayed, {**pair, pre: {"desktop": "scan"}}),
           match="both install")
    expect("missing_edition", lambda: shipments.audit_shipments(delayed, {**pair, pre: {}}), match="desktop")
    expect("guard_isolated", lambda: graph.audit_dependencies(chain(guard, "x/tree.py"), {}), match="forbidden local")
    assert graph.audit_dependencies(chain(pre, guard), {}) == []
    checks["allowed_dependency"] = "accepted"
    expect("indirect_dependency_refused", lambda: graph.audit_dependencies(chain(scan, "x/hop.py", "y/voices.py"), {}),
           match="forbidden dependencies")
    site = {"file": "HearthAV/core/crates/tree/src/lib.rs", "name": "oak"}
    abi = {"bpf_hooks": [dict(site, line=1, family="map", section="oak", function="plant")],
           "bpf_maps": [dict(site, line=2)], "static_asserts": [dict(site, line=3, label="oak", assertion="tree")],
           "ipc": {"constants": [], "listeners": ["oak"], "listener_sites": [dict(site, line=4)],
                   "client_sites": [dict(site, line=5)]}}
    ledgers = []
    for out in (product / "docs/generated", root / "output", product / "docs/generated"):
        text = render_docs.render_abi_ipc_bpf(abi, {}, {}, root, out)
        rel = os.path.relpath(root / site["file"], out)
        assert all(text.count(f"({rel}#L{n})") == 1 for n in range(1, 6))
        ledgers.append(sha(text.encode()))
    assert ledgers[0] == ledgers[2] != ledgers[1]
    checks["relative_abi_paths"] = ledgers
    assert set(checks) == set(CASES["checks"])
    return checks


def compare():
    outputs, inputs, imports = {}, {}, {}
    with tempfile.TemporaryDirectory() as td:
        for side in ("before", "after"):
            directory = Path(td) / side
            paths = stage(CASES[side], directory)
            inputs[side] = {"commit": CASES[side], "tool_sha256": paths}
            output = json.loads(subprocess.check_output(
                [sys.executable, "-IBS", str(HERE), side], cwd=directory,
                env={**os.environ, "REVIEW_WORKDIR": str(directory.resolve())},
            ))
            seed_hits = output.pop("seed_hits")
            imports[side] = output.pop("imports")
            outputs[side] = output
    assert outputs["before"] == outputs["after"]
    return {"inputs": inputs, "cases_sha256": sha(INPUT), "review_sha256": sha(HERE.read_bytes()),
            "semantic_sha256": {s: signature(data) for s, data in outputs.items()},
            "contract_import_attempts": imports, "baseline_seed_hits_after": seed_hits, "common": outputs["after"]}


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps(compare(), sort_keys=True, indent=2))
    else:
        assert sys.argv[1] in ("before", "after") and os.environ.get("REVIEW_WORKDIR") == str(Path.cwd())
        sys.path.insert(0, str(Path.cwd() / "HearthAV/tools"))
        import gen_docs
        import python_graph as graph
        import shipments
        from arch import ANALYZER_VERSION, cached_graph, extract_c_bpf, fitness_gates, render_docs
        from arch.cache_store import CacheStore
        graph_rows, seed_hits = graph_checks()
        links = link_checks()
        checks = validation()
        contract_rows, traces = contracts()
        print(json.dumps({"graph": graph_rows, "links": links, "validation": checks, "seed_hits": seed_hits,
                          "contracts": contract_rows, "imports": traces, "analyzer": ANALYZER_VERSION}))
