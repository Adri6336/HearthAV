"""Replay the independent, static path and link controls for ADR 0012."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
MANIFEST = "138229a4ad28a4ee0c3070222a1b096a354baaf0c59c547f969e7512177053b5"
TOOLS = ("HearthAV/tools/arch", "HearthAV/tools/python_graph.py", "HearthAV/tools/shipments.py")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def controls():
    raw = (HERE / "docs_controls.json").read_bytes()
    require(digest(raw) == MANIFEST, "control drift")
    return json.loads(raw)


def write(path, text):
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_text(text, encoding="utf-8")


def cached_twice(path, function):
    """Compare disabled, loaded and warm persisted caches, using a new store each time."""
    from arch import ANALYZER_VERSION
    from arch.cache_store import CacheStore

    expected = function(None)
    traffic = []
    for _ in range(2):
        cache = CacheStore(path, ANALYZER_VERSION)
        require(function(cache) == expected, f"cached result differs in {path.name}")
        traffic.append([cache.hits, cache.misses])
        cache.save()
    require(traffic[-1][0] > 0 and not traffic[-1][1], "did not exercise a warm cache")
    return {"sha256": digest(encode(expected)), "hits_misses": traffic}, expected


def links(repo, root, plan):
    from arch.fitness_gates import audit_markdown_links

    write(repo / "README.md", plan["front"])
    write(root / "glossary.txt", "card")
    chapters = plan["chapters"]
    for chapter in chapters:
        write(root / chapter / "swatch.md", plan["markdown"])
        (root / chapter / "loom").mkdir()
    old, new = (root / chapter / "loom/ochre.dat" for chapter in chapters)
    write(old, "ochre")
    results = []
    for missing in reversed(chapters):
        if missing == chapters[0]:
            old.rename(new)
        row, actual = cached_twice(repo / "links.json", lambda cache: audit_markdown_links(root, repo, cache))
        count, broken = plan["links_expected"]
        require(actual == (count, [(f"HearthAV/{missing}/swatch.md", name) for name in broken]),
                "relative target or duplicate count")
        row["checked"], row["broken"] = actual
        results.append(row)
    return results


def abi(repo, root, plan):
    from arch.render_docs import render_abi_ipc_bpf

    sites = [dict(file=f"HearthAV/{f}", line=n) for f, n in plan["sites"]]
    record = dict(bpf_hooks=[dict(**sites[0], family="sample", section="clay", function="pigment")],
                  bpf_maps=[dict(**sites[1], name="ochre")],
                  static_asserts=[dict(**sites[2], assertion="shade", label="umber")],
                  ipc=dict(constants=[], listeners=["ocher"],
                           listener_sites=[dict(**sites[3], name="ocher")],
                           client_sites=[dict(**s, name="ocher") for s in sites[4:]]))
    results = {}
    for dest, prefix in plan["outputs"] + plan["outputs"][:1]:
        ledger = render_abi_ipc_bpf(record, {}, {}, repo, root / dest)
        actual = re.findall(r"\]\(([^)]+#L\d+)\)", ledger)
        expected = [f"{prefix}{f}#L{line}" for f, line in plan["sites"]]
        require(actual == expected, "rendered link paths, order or anchors changed")
        row = dict(ledger_sha256=digest(ledger.encode()), links=actual)
        require(results.setdefault(dest, row) == row, "renderer retained another output directory")
    return results


def rejection(action, message):
    try:
        action()
    except ValueError as exc:
        require(message in str(exc), str(exc))
        return str(exc)
    raise ValueError(f"missing rejection {message}")


def sources(repo, root, plan):
    import python_graph as graph
    import shipments
    from arch.cached_graph import cached_source_index

    files = plan["files"]
    for name, body in files.items():
        write(root / name, body)
    paths = ["weft", "tests/fabric/test_tiles.py", *plan["clients"], *plan["sources"]]
    require(graph.python_paths(root, {"weft"}) == sorted(paths), "source discovery")
    outcomes = [rejection(lambda: graph.python_paths(root, {}), "Declare Python entrypoint weft"),
                rejection(lambda: graph.python_paths(root, {"weft", "copper"}), "Missing Python entrypoints")]
    sub = dict(id="loom", subdirs=["samples", "pigments"], py_modules=[], py_entrypoints=["weft"],
               rust_bins=[], rust_crates=[])
    manifest = dict(subsystems=[sub])
    rows = {}
    clients = plan["clients"]
    for state, *colors in plan["states"]:
        mapping = plan["sources"].copy()
        for i, client in enumerate(clients):
            reverse = i == 2 or (i == 0 and state in ("reverse_first", "edit_second"))
            editions = plan["order"][::-1] if reverse else plan["order"]
            mapping[client] = {edition: "folio/" + Path(client).name for edition in editions}
        content = plan["substitution"] if state == "edit_second" else files[clients[1]]
        require(len(content) == len(files[clients[1]]), "fixture size changed")
        write(root / clients[1], content)
        if state == "restore":
            write(root / plan["additional"], "# new card\n")
        row, index = cached_twice(repo / "sources.json",
                                  lambda cache: cached_source_index(root, manifest, mapping, graph, cache))
        require(index == graph.source_index(root, manifest, mapping), "uncached index disagrees")
        require(sorted(index) == sorted(paths + ([plan["additional"]] if state == "restore" else [])),
                "source inventory")
        for client, color in zip(clients, colors, strict=True):
            expected = [dict(kind="module", line=1, target=f"pigments/{color}.py")]
            require(index[client]["references"] == expected, f"{state} sibling mismatch {client}")
        require(not graph.audit_dependencies(index, manifest), "unexpected cycle")
        shipments.audit_shipments(index, mapping)
        row["resolved"] = colors
        rows[state] = row
    return dict(discovery_errors=outcomes, siblings=rows)


def boundaries(plan):
    import python_graph
    import shipments

    def node(target=None, kind="module"):
        refs = [dict(kind=kind, target=target, line=6)] if target else []
        return dict(role="runtime", owner="loom", references=refs)

    a, b = plan["deferred"]
    mapping = {a: {"offline": "office/scanner.py", "rescue": "other/scanner.py"}, b: {}}
    shipments.audit_shipments({a: node(b, "deferred"), b: node()}, mapping)
    missing = rejection(lambda: shipments.audit_shipments({a: node(b), b: node()}, mapping), "missing from")
    front, middle, target = plan["graph"]
    graph = {front: node(middle), middle: node(), target: node()}
    require(not python_graph.audit_dependencies(graph, {}), "unexpected boundary failure")
    graph[middle] = node(target)
    denied = rejection(lambda: python_graph.audit_dependencies(graph, {}), "can reach forbidden dependencies")
    return dict(shipment=missing, dependency=denied)


def worker(repo):
    sys.path.insert(0, str(Path.cwd() / "HearthAV/tools"))
    from arch.extract_c_bpf import extract_c_and_bash_metrics

    plan = controls()
    root = repo / "HearthAV"
    results = dict(markdown=links(repo, root, plan), abi=abi(repo, root, plan),
                   python=sources(repo, root, plan), boundaries=boundaries(plan))
    row, metrics = cached_twice(repo / "counts.json", lambda cache: extract_c_and_bash_metrics(root, repo, cache))
    require((metrics["c_total_loc"], metrics["sh_total_loc"]) == (3, 2), "C or shell source inventory")
    results["native"] = dict(row, metrics=metrics)
    print(encode(results).decode())


def archive(revision, names):
    return subprocess.check_output(["git", "--no-replace-objects", "archive", revision, "--", *names], timeout=30)


def evaluate(revision):
    with tempfile.TemporaryDirectory(prefix="docs-law5-") as scratch:
        with tarfile.open(fileobj=io.BytesIO(archive(revision, TOOLS))) as bundle:
            for member in bundle:
                path = Path(member.name)
                require(not path.is_absolute() and ".." not in path.parts, "archive path")
                if member.isfile() and path.suffix == ".py":
                    target = Path(scratch) / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(bundle.extractfile(member).read())
        return json.loads(subprocess.check_output(
            [sys.executable, "-IBS", str(Path(__file__).resolve()), "--worker"], cwd=scratch, timeout=45))


def overlap(plan):
    names = set(plan["files"]) | {f for f, _ in plan["sites"]} | {plan["additional"], "loom/ochre.dat"}
    with tarfile.open(fileobj=io.BytesIO(archive(plan["candidate"], ["HearthAV/tests/docs"]))) as bundle:
        tests = [bundle.extractfile(m).read() for m in bundle if m.isfile() and m.name.endswith(".py")]
    shared = sorted(name for name in names if any(name.encode() in t for t in tests))
    return dict(files=len(tests), paths=len(names), shared=shared)


def run():
    plan = controls()
    results = {side: evaluate(plan[side]) for side in ("base", "candidate")}
    require(results["base"] == results["candidate"], "revision outputs differ")
    receipt = dict(base=plan["base"], candidate=plan["candidate"], inputs_sha256=MANIFEST,
                   runner_sha256=digest(Path(__file__).read_bytes()), overlap=overlap(plan),
                   output_sha256={k: digest(encode(v)) for k, v in results.items()},
                   common_output=results["base"])
    if sys.argv[1:] == ["--verify"]:
        require(receipt == json.loads((HERE / "docs_results.json").read_bytes()), "recorded result differs")
        print("Reproduced documentation controls")
    else:
        require(len(sys.argv) == 1, "use --verify to check the recorded receipt")
        print(json.dumps(receipt, sort_keys=True, indent=2))


if __name__ == "__main__":
    if sys.argv[1:] == ["--worker"]:
        with tempfile.TemporaryDirectory(prefix="swatches-") as directory:
            worker(Path(directory))
    else:
        run()
