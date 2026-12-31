# SPDX-License-Identifier: GPL-2.0-only
"""Recheck the two immutable source inventories with inert, labelled examples."""
import ast
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

SELF = Path(__file__).resolve()
HERE = SELF.parent
DATA = (HERE / "inputs.json").read_bytes()
PIN = "22dbe2640a5afad3a66aea2a8a1383c79388589baba32a35f323bd8f2c7a5cf7"
if hashlib.sha256(DATA).hexdigest() != PIN:
    raise SystemExit("Frozen inventory inputs changed")
F = json.loads(DATA)


def digest(obj):
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def write_text(root, rel, text):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def manifest(stage):
    subs = []
    for sid in ("brass", "dome"):
        modules = ["glance"] if sid == "brass" else ["reticle"]
        if stage["lens_owner"] == sid:
            modules.append("lenskit")
        if stage["parallax"] and F["stage_rules"]["parallax_owner"] == sid:
            modules.append("parallax")
        subs.append(dict(id=sid, name=sid.title(), privilege="unprivileged-user", purpose="Survey",
                         py_modules=modules, rust_crates=[], rust_bins=[], c_files=[],
                         py_entrypoints=["bin/orbit-catalog"] if sid == "brass" else [],
                         subdirs=[k for k, v in F["folders"].items() if v == sid],
                         systemd_units=[k for k, v in F["unit_owners"].items() if v == sid]))
    return {"subsystems": subs}


def expected(stage):
    rules = F["stage_rules"]
    sources = dict(F["stable_sources"])
    sources["src/dome/lenskit.py"] = [stage["lens_owner"], rules["lens_role"]]
    modules = list(F["stable_modules"])
    suites = list(F["stable_tests"])
    imports = {"glance": [rules["glance_import"]], "lenskit": [], "reticle": []}
    tests = {"glance": [rules["glance_test"]], "lenskit": [], "reticle": []}
    if stage["parallax"]:
        sources[stage["parallax"]] = [rules["parallax_owner"], rules["parallax_role"]]
        modules.append(stage["parallax"])
        imports["parallax"] = []
        tests["parallax"] = [F["new_test"]]
        for name in rules["parallax_importers"]:
            imports[name] = ["parallax"]
    if stage["test"]:
        suites.append(F["new_test"])
        sources[F["new_test"]] = [None, "test"]
    owners = {Path(name).stem: sources[name][0] for name in modules}
    return dict(sources=sources, modules=sorted(modules), suites=sorted(suites),
                imports=imports, tests=tests, module_owners=owners, unit_owners=F["unit_owners"],
                errors=[], diagnostics=F["diagnostics"], links=F["expected_links"])


def collect(root, stage, cache):
    import python_graph as graph
    from arch import cached_graph, extract_py, extract_trust, fitness_gates, render_docs

    config = manifest(stage)
    ships = F["shipments"]
    boundary = fitness_gates.audit_research_boundary(config, root, root.parent, cache)
    index = cached_graph.cached_source_index(root, config, ships, graph, cache)
    modules, suites, stats = extract_py.extract_python_modules(root, graph, index, cache)
    trust = {"units": [extract_trust.parse_systemd_unit(root / u, set(), root) for u in F["units"]]}
    owners, errors = fitness_gates.audit_classification(config, modules, {}, trust, root)
    invalid = copy.deepcopy(config)
    dome = invalid["subsystems"][1]
    dome["py_modules"].remove("reticle")
    dome["systemd_units"].remove("system/dawn.service")
    dome["py_modules"].append("glance")
    dome["systemd_units"].append("system/tilt.service")
    _, diagnostics = fitness_gates.audit_classification(invalid, modules, {}, trust, root)
    md = render_docs.render_subsystem_map(config, modules, {}, ships, trust, root.parent, root / "docs/generated")
    rows = md.split("## Python payloads and service entrypoints", 1)[1].splitlines()
    links = {}
    for row in rows:
        if row.startswith("| ["):
            name, *targets = re.findall(r"\]\(\.\./\.\./([^)]+)\)", row)
            links[name] = targets
    observed = dict(sources={k: [v["owner"], v["role"]] for k, v in index.items()},
                    modules=sorted(v["rel"] for v in modules.values()), suites=suites,
                    imports={k: v["imports"] for k, v in modules.items()},
                    tests={k: v["tests"] for k, v in modules.items()},
                    module_owners=owners["mod_to_sub"], unit_owners=owners["unit_to_sub"],
                    errors=errors, diagnostics=diagnostics, links=links)
    full = [boundary, index, modules, suites, stats, trust, owners, errors, diagnostics, md]
    return observed, digest(full), index == graph.source_index(root, config, ships)


def worker(root):
    sys.path.insert(0, str(Path.cwd() / "HearthAV/tools"))
    from arch import ANALYZER_VERSION
    from arch.cache_store import CacheStore

    for rel, text in (F["files"] | F["units"]).items():
        write_text(root, rel, text)
    results, failures, counts, reuse = {}, [], {}, []
    prev = None
    for state in F["stages"]:
        name = state["name"]
        path = state["parallax"]
        if path and not prev:
            write_text(root, path, F["new_content"])
            write_text(root, F["new_test"], F["new_test_content"])
        elif path and path != prev:
            (root / prev).rename(root / path)
        elif prev and not path:
            (root / prev).unlink()
            (root / F["new_test"]).unlink()
        prev = path
        cache = CacheStore(root.parent / "cache.json", ANALYZER_VERSION)
        observed, digest_cached, plain_match = collect(root, state, cache)
        if cache.dirty and not cache.save():
            raise RuntimeError("Cache save failed")
        if name != "initial" and not cache.hits:
            raise RuntimeError("No cache reuse on subsequent check")
        fresh, digest_fresh, standalone_match = collect(root, state, None)
        if not plain_match or not standalone_match:
            failures.append([name, "standalone source graph"])
        if digest_fresh != digest_cached or fresh != observed:
            failures.append([name, "cache divergence", digest_fresh, digest_cached])
        for label, want in expected(state).items():
            if observed[label] != want:
                failures.append([name, label, want, observed[label]])
        results[name] = digest_cached
        counts[name] = len(observed["sources"])
        if cache.hits:
            reuse.append(name)
        if name == "initial":
            initial = {key: observed[key] for key in ("links", "diagnostics")}
    return dict(failures=failures, state_sha256=results, source_counts=counts,
                states_with_cache_hits=reuse, initial=initial)


def snapshot(rev):
    paths = ["HearthAV/tools/arch", "HearthAV/tools/python_graph.py"]
    tests = ["HearthAV/tests/docs/test_arch_fitness.py", "HearthAV/tests/docs/test_doc_graph.py"]
    archive = subprocess.check_output(["git", "--no-replace-objects", "archive", rev, "--", *paths, *tests])
    strings = set()
    with tempfile.TemporaryDirectory(prefix="inventory-") as scratch:
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            for member in tar:
                if not member.isfile() or not member.name.endswith(".py"):
                    continue
                text = tar.extractfile(member).read().decode("utf-8")
                if member.name in tests:
                    strings.update(n.value for n in ast.walk(ast.parse(text)) if
                                   isinstance(n, ast.Constant) and isinstance(n.value, str))
                else:
                    if Path(member.name).is_absolute() or ".." in Path(member.name).parts:
                        raise ValueError(member.name)
                    write_text(Path(scratch), member.name, text)
        command = [sys.executable, "-IBS", str(SELF), "--worker"]
        result = json.loads(subprocess.check_output(command, cwd=scratch))
    texts = set(F["files"].values()) | set(F["units"].values()) | {F["new_content"], F["new_test_content"]}
    result.update(unique_fixture_bodies=len(texts), test_literal_matches=sorted(texts & strings))
    return result


def main():
    if sys.argv[1:] == ["--worker"]:
        with tempfile.TemporaryDirectory(prefix="survey-") as survey:
            print(json.dumps(worker(Path(survey) / "HearthAV")))
        return
    if sys.argv[1:] not in ([], ["--verify"]):
        raise SystemExit("usage: replay.py [--verify]")
    before, after = F["revisions"]
    runs = {rev: snapshot(rev) for rev in F["revisions"]}
    changed = [k for k, v in runs[before]["state_sha256"].items() if runs[after]["state_sha256"][k] != v]
    report = dict(inputs_sha256=PIN, replay_sha256=hashlib.sha256(SELF.read_bytes()).hexdigest(),
                  runs=runs, different_states=changed)
    if len(sys.argv) == 1:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    elif json.loads((HERE / "results.json").read_bytes()) != report:
        raise SystemExit("Replay differs from the saved receipt")
    if changed or any(run["failures"] for run in runs.values()):
        raise SystemExit("Check results.json for differences")
    if len(sys.argv) > 1:
        print("Verified both revisions, six states each, cached and uncached.")


if __name__ == "__main__":
    main()
