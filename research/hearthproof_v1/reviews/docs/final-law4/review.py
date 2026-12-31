#!/usr/bin/env python3
"""Read frozen source blobs and compare reference, metric, report and contract behavior."""
import ast
import hashlib
import textwrap
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve()
INPUT = HERE.with_name("cases.json").read_bytes()
CASES = json.loads(INPUT)
ROOT = Path.cwd()
PRODUCT = ROOT / "HearthAV"
CONTRACTS = PRODUCT / "contracts"
TOOL = PRODUCT / "tools/hearth_contracts.py"
CACHE = ROOT / "cache.json"
IPC = CONTRACTS / "ipc_protocols.json"
FFI = CONTRACTS / "native_ffi.json"
GATE = PRODUCT / "core/bins/hearthd/src/gate.rs"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stage(rev, folder):
    git = ["git", "--no-replace-objects"]
    tools = "HearthAV/tools/"
    names = subprocess.check_output(git + ["ls-tree", "-r", "--name-only", rev, "--",
                                           tools + "arch"]).decode().splitlines()
    paths = [p for p in names if p.endswith(".py")]
    paths.extend(tools + p + ".py" for p in ("python_graph", "shipments", "gen_docs", "hearth_contracts"))
    paths.append("HearthAV/src/offline_rescue/offline_report.py")
    requests = "".join(f"{rev}:{p}\n" for p in paths).encode()
    stream = io.BytesIO(subprocess.check_output(git + ["cat-file", "--batch"], input=requests))
    hashes = {}
    for path in paths:
        _, kind, size = stream.readline().split()
        assert kind == b"blob"
        data = stream.read(int(size))
        assert len(data) == int(size) and stream.read(1) == b"\n"
        target = folder / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        hashes[path] = sha(data)
    assert not stream.read()
    return hashes


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode())


def reference_checks(after):
    garden = ROOT / "garden"
    manifest = {"subsystems": [{"id": "orchard", "py_modules": ["ash", "seed", "fir", "oak", "herb"],
                                "subdirs": ["grove", "src/plot"], "rust_bins": [], "rust_crates": []}]}
    for name in CASES["targets"]:
        write(garden / name, "# garden\n")
    rows = {}
    for label, (src, expected) in CASES["references"].items():
        name = f"grove/{label}.py"
        write(garden / name, src)
        tree = ast.parse(src)
        sites = [node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom, ast.Call, ast.Assign))]
        parents = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
        if after:
            actual, links = graph._reference_sites(tree)
            assert sites == actual
            for node in sites:
                while node in parents:
                    assert links[node] is parents[node]
                    node = parents[node]
        rows[name] = {"sites": len(sites)}
    direct = graph.source_index(garden, manifest, {})
    assert cached_graph.cached_source_index(garden, manifest, {}, graph) == direct
    path = ROOT / "references.json"
    for repeat in (False, True):
        cache = gen_docs.cache_store.CacheStore(path, gen_docs.ANALYZER_VERSION)
        index = cached_graph.cached_source_index(garden, manifest, {}, graph, cache)
        assert index == direct and cache.hits == (len(index) if repeat else 0)
        assert cache.misses == (0 if repeat else len(index))
        cache.save()
    for name, row in rows.items():
        refs = [[ref["line"], ref["kind"], ref["target"]] for ref in direct[name]["references"]]
        assert refs == CASES["references"][Path(name).stem][1], (name, refs)
        row["references"] = refs
    return {"files": len(direct), "cache_sha256": sha(path.read_bytes()), "samples": rows}


def complexity_checks():
    metrics, projections = {}, {}
    for name, (body, expected) in CASES["complexity"].items():
        prefix = "async " if name == "async" else ""
        src = prefix + "def sample():\n" + textwrap.indent(body, "    ") + "\n"
        fn = ast.parse(src).body[0]
        got = [extract_py.cyclomatic(fn), *extract_py.cognitive_and_nesting(fn)]
        assert got == expected, (name, got)
        metrics[name] = got
        projections[name] = extract_py.analyze_python_source(src)
        assert not projections[name].get("parse_error")
    return {"scores": metrics, "whole_file_metrics_sha256": sha(json.dumps(projections, sort_keys=True).encode())}


def report_checks():
    token = "[untrusted-claim]"
    rows = []

    def verify(value, expected, matches):
        spans = [match.span() for match in reports._SPOOF_VERDICT_RE.finditer(value)]
        assert len(spans) == matches
        assert reports.defang_spoof_claims(value) == expected
        for render in (reports.sanitize_untrusted_text, reports.text):
            assert render(value) == expected
            assert render(value, limit=12) == expected[:12]
        rows.append((value, expected, spans))

    for claim in CASES["prose"]:
        verify(claim, token, 1)
        verify("Notice — " + claim.upper() + "!", "Notice — " + token + "!", 1)
        verify("“" + claim.lower().replace(" ", "  ") + "”", "“" + token + "”", 1)
        verify(claim + " / " + claim, token + " / " + token, 2)
    for claim in CASES["framed"]:
        verify("row" + claim + "item", "row" + token + "item", 1)
    for phrase in CASES["ordinary"] + ["The small clearing", "All clearings are open"]:
        verify(phrase, phrase, 0)
    return {"inputs": len(rows), "matches": sum(len(r[2]) for r in rows),
            "observations_sha256": sha(json.dumps(rows).encode())}


def contract_checks(after):
    source = "HearthAV/garden.py"
    write(ROOT / source, 'KEY = "leaf"\nDEFAULTS = {}\nCHOICES = {}\n')
    for name in CASES["contract_literals"]:
        write(GATE.with_name(name), "struct WallCueFrame { leaf: u32 }\n" if name == "wall.rs" else "// garden\n")
    alerts = {"python_source": source, "defense_report_keys": [], "notices_keys": [],
              "wall_required_keys": [], "gate_required_keys": []}
    cues = {"python_source": source, "frame_keys": ["leaf"], "accepted_kinds": []}
    prefs = {"source": source, "default_keys": [], "choice_keys": {}}
    write(IPC, json.dumps({"protocols": {"alerts-v3": alerts, "wall-cues": cues}, "preferences_store": prefs}))
    for spec in (FFI, CONTRACTS / "bpf_abi.json"):
        write(spec, '{"structs":[]}')
    hc.generate_all(ROOT)

    def check(missing=None):
        cache = gen_docs.cache_store.CacheStore(CACHE, gen_docs.ANALYZER_VERSION)
        with patch.object(shutil, "which", return_value=None):
            try:
                errors = gen_docs._check_contracts_cached(cache)
            except FileNotFoundError as err:
                assert not after and missing and Path(err.filename) == missing and not cache.dirty
                return {"raised": type(err).__name__, "file": missing.relative_to(ROOT).as_posix()}
        if missing:
            assert after and len(errors) == 1 and str(missing) in errors[0]
            assert not cache.dirty and not cache.hits
            return {"returned": errors[0].replace(str(ROOT) + "/", "")}
        assert not errors
        cache.save()
        return cache.hits

    assert check() == 0 and check() == 1
    results = {}
    for name in CASES["contract_literals"]:
        path = GATE.with_name(name)
        original = path.read_bytes()
        path.unlink()
        results[name] = check(path)
        assert check(path) == results[name]
        path.write_bytes(original)
        assert check() == 1
    return results


def compare():
    paired, detail = {}, {}
    with tempfile.TemporaryDirectory() as temp:
        for side in ("before", "after"):
            folder = Path(temp) / side
            hashes = stage(CASES[side], folder)
            output = subprocess.check_output([sys.executable, "-IBS", str(HERE), side], cwd=folder,
                                             env={**os.environ, "REVIEW_WORKDIR": str(folder.resolve())})
            paired[side] = json.loads(output)
            detail[side] = {"commit": CASES[side], "inputs": hashes, "contracts": paired[side].pop("contracts"),
                            "observations_sha256": sha(json.dumps(paired[side], sort_keys=True).encode())}
    assert paired["before"] == paired["after"]
    return {"cases_sha256": sha(INPUT), "review_sha256": sha(HERE.read_bytes()), "revisions": detail,
            "shared": paired["after"]}


if __name__ == "__main__":
    if len(sys.argv) == 1:
        print(json.dumps(compare(), sort_keys=True, indent=2))
    else:
        assert sys.argv[1] in ("before", "after") and os.environ.get("REVIEW_WORKDIR") == str(ROOT)
        sys.path[:0] = [str(TOOL.parent), str(PRODUCT / "src/offline_rescue")]
        import gen_docs
        import hearth_contracts as hc
        import offline_report as reports
        import python_graph as graph
        from arch import cached_graph, extract_py
        after = sys.argv[1] == "after"
        print(json.dumps({"graph": reference_checks(after), "complexity": complexity_checks(),
                          "report": report_checks(), "contracts": contract_checks(after)}))
